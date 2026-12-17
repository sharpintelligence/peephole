package imagescan

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/sharpintelligence/peephole/internal/metrics"
)

// Paths of the scan API.
const (
	PathPrefix = "/api/scan/v1/"
	claimPath  = PathPrefix + "claim"
	resultPath = PathPrefix + "result"
)

const (
	maxResultBytes = 16 << 20
	claimLifetime  = 45 * time.Minute
	uploadTimeout  = time.Minute
	jsonType       = "application/json"
	countedOK      = "ok"
	countedRefused = "refused"
)

// Queue keeps the scans that are wanted and their results.
type Queue interface {
	// ClaimScan hands out the next scan that is due. It reports false when
	// there is none. DatabaseNotBefore is the date of the database the stored
	// report was made with, or zero.
	ClaimScan(ctx context.Context, lifetime time.Duration) (Job, bool, error)
	// FinishScan stores a result. It reports false, and stores nothing,
	// unless the result names the job, the live claim and the exact target.
	FinishScan(ctx context.Context, result Result) (bool, error)
}

// API serves the two calls a worker can make.
type API struct {
	Queue          Queue
	TokenHashes    []string
	MaxDatabaseAge time.Duration
	Logger         *slog.Logger
	Metrics        *metrics.Registry
	Now            func() time.Time
}

// Handler returns the routes below PathPrefix.
func (a *API) Handler() http.Handler {
	counter := a.Metrics.NewCounter("peephole_image_scans_total", "Answers of scan workers by result.", "result")
	latest := a.Metrics.NewGauge("peephole_last_successful_image_scan_timestamp_seconds", "When a scan worker last delivered a result.")
	routes := http.NewServeMux()
	routes.HandleFunc("POST "+claimPath, a.claim)
	routes.HandleFunc("POST "+resultPath, func(writer http.ResponseWriter, request *http.Request) {
		status, counted := a.finish(writer, request)
		counter.Increment(counted)
		if counted == countedOK {
			latest.Set(float64(a.Now().Unix()))
		}
		writer.WriteHeader(status)
	})
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if !authorized(request.Header.Get("Authorization"), a.TokenHashes) {
			writer.WriteHeader(http.StatusUnauthorized)
			return
		}
		routes.ServeHTTP(writer, request)
	})
}

func (a *API) claim(writer http.ResponseWriter, request *http.Request) {
	job, found, err := a.Queue.ClaimScan(request.Context(), claimLifetime)
	if err != nil {
		a.Logger.ErrorContext(request.Context(), "scan not claimed", "error", err)
		writer.WriteHeader(http.StatusInternalServerError)
		return
	}
	if !found {
		writer.WriteHeader(http.StatusNoContent)
		return
	}
	if oldest := a.Now().Add(-a.MaxDatabaseAge); oldest.After(job.DatabaseNotBefore) {
		job.DatabaseNotBefore = oldest
	}
	writer.Header().Set("Content-Type", jsonType)
	_ = json.NewEncoder(writer).Encode(job)
}

func (a *API) finish(writer http.ResponseWriter, request *http.Request) (status int, counted string) {
	ctx := request.Context()
	_ = http.NewResponseController(writer).SetReadDeadline(time.Now().Add(uploadTimeout))
	result, err := decodeResult(http.MaxBytesReader(writer, request.Body, maxResultBytes))
	var oversized *http.MaxBytesError
	if errors.As(err, &oversized) {
		return http.StatusRequestEntityTooLarge, countedRefused
	}
	if err == nil {
		err = result.validate(a.Now())
	}
	if err != nil {
		a.Logger.WarnContext(ctx, "scan result refused", "error", err)
		return http.StatusUnprocessableEntity, countedRefused
	}
	if result.Report != nil && result.DatabaseBuiltAt.Before(a.Now().Add(-a.MaxDatabaseAge)) {
		result.Report, result.Failure = nil, DatabaseOutdated
	}
	stored, err := a.Queue.FinishScan(ctx, result)
	switch {
	case err != nil:
		a.Logger.ErrorContext(ctx, "scan result not stored", "error", err)
		return http.StatusInternalServerError, countedRefused
	case !stored:
		a.Logger.WarnContext(ctx, "scan result does not belong to a live claim", "job", result.ID)
		return http.StatusConflict, countedRefused
	case result.Failure != "":
		return http.StatusNoContent, string(result.Failure)
	default:
		return http.StatusNoContent, countedOK
	}
}

func decodeResult(body io.Reader) (Result, error) {
	var result Result
	decoder := json.NewDecoder(body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil {
		return Result{}, err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return Result{}, errors.Join(ErrInvalid, err)
	}
	return result, nil
}

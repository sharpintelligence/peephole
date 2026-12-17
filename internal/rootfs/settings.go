package rootfs

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

const (
	configurationKey = "config"
	environmentKey   = "Env"
	labelsKey        = "Labels"
	keySeparator     = "."
	noValue          = "unset"
)

var (
	// buildRecords say how an image was made. What they led to is in its
	// files and its other settings.
	buildRecords = []string{"container_config", "history", "rootfs"}

	// absent are the values that mean the same as no entry.
	absent = []string{"null", `""`, "[]", "{}", "false"}
)

// Settings returns every entry of an image configuration as JSON under its
// name, such as config.User, with one for each variable and label. It does
// not need to know an entry to list it. The result is nil if the
// configuration cannot be read in exactly one way.
func Settings(configuration []byte) map[string]string {
	var all map[string]jsontext.Value
	if json.Unmarshal(configuration, &all) != nil || all == nil {
		return nil
	}
	var started struct {
		Values map[string]jsontext.Value `json:"config"`
	}
	var listed struct {
		Config struct {
			Environment []string          `json:"Env"`
			Labels      map[string]string `json:"Labels"`
		} `json:"config"`
	}
	if json.Unmarshal(configuration, &started) != nil || json.Unmarshal(configuration, &listed) != nil {
		return nil
	}
	settings := map[string]string{}
	addValues(settings, "", all, append([]string{configurationKey}, buildRecords...))
	addValues(settings, configurationKey+keySeparator, started.Values, []string{environmentKey, labelsKey})
	for name, value := range listed.Config.Labels {
		settings[strings.Join([]string{configurationKey, labelsKey, name}, keySeparator)] = strconv.Quote(value)
	}
	addVariables(settings, listed.Config.Environment)
	return settings
}

// addVariables numbers a variable that is set more than once, because which
// one counts depends on who reads them.
func addVariables(settings map[string]string, variables []string) {
	seen := map[string]int{}
	for _, variable := range variables {
		name, value, assigned := strings.Cut(variable, "=")
		if value = strconv.Quote(value); !assigned {
			value = noValue
		}
		key := strings.Join([]string{configurationKey, environmentKey, name}, keySeparator)
		if seen[name]++; seen[name] > 1 {
			key = fmt.Sprintf("%s (%d)", key, seen[name])
		}
		settings[key] = value
	}
}

func addValues(settings map[string]string, prefix string, values map[string]jsontext.Value, left []string) {
	for name, value := range values {
		if slices.Contains(left, name) || value.Compact() != nil || slices.Contains(absent, string(value)) {
			continue
		}
		settings[prefix+name] = string(value)
	}
}

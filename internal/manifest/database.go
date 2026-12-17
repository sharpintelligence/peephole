package manifest

import (
	"encoding/base64"
	"maps"
	"regexp"
	"slices"
	"strings"
)

const clusterCertificate = "ConfigMap/kube-root-ca.crt"

var (
	databaseAddress = regexp.MustCompile(`(?i)\b(postgres(ql)?|mysql|mariadb|mongodb|sqlserver|mssql|oracle|cockroachdb|clickhouse|cassandra|redis|rediss|jdbc:[a-z0-9]+|sqlite3?|ldaps?)(\+[a-z0-9]+)?:`)
	databaseName    = regexp.MustCompile(`(?i)(^|[^a-z])(db|dbs|database|databases|dsn|jdbc|pg[a-z]*|postgres(ql)?|psql|mysql|mariadb|mongo(db)?|mssql|sqlserver|sql|sqlite|cockroach(db)?|cassandra|clickhouse|redis|valkey|migrat[a-z]*|alembic|flyway|liquibase|prisma|goose)($|[^a-z])|database|postgres|mysql|mongo`)
	keyMaterial     = regexp.MustCompile(`[A-Za-z0-9+/=]{40,}`)
	wordStart       = regexp.MustCompile(`([a-z0-9])([A-Z])`)
)

func namesDatabase(name string) bool {
	return databaseName.MatchString(wordStart.ReplaceAllString(name, "${1}_$2"))
}

func (a accessIndex) mayMigrate(candidate pair, spec any) string {
	if !sameValue(initImages(podSpec(candidate.before)), initImages(podSpec(candidate.after))) {
		return "an init container has a new image"
	}
	for _, container := range containersOf(spec) {
		name := text(at(container, nameField))
		for _, variable := range list(at(container, "env")) {
			if namesDatabase(text(at(variable, nameField))) || databaseAddress.MatchString(text(at(variable, valueField))) {
				return "the variable " + shownWord(text(at(variable, nameField))) + " of container " + shownWord(name)
			}
		}
		for _, argument := range append(texts(at(container, "command")), texts(at(container, "args"))...) {
			if namesDatabase(argument) || databaseAddress.MatchString(argument) {
				return "the command of container " + shownWord(name)
			}
		}
	}
	for _, reference := range slices.Sorted(maps.Keys(configurationOf(spec))) {
		if strings.HasSuffix(reference, "/") || reference == clusterCertificate {
			continue
		}
		if namesDatabase(reference[strings.Index(reference, "/")+1:]) {
			return "it reads " + shownWord(reference)
		}
		if len(a.configuration[reference]) == 0 {
			return "it reads " + shownWord(reference) + ", which is not part of the rendering"
		}
		for _, configuration := range a.configuration[reference] {
			for _, field := range immutableDataFields {
				entries, _ := configuration.content[field].(object)
				for key, value := range entries {
					written := text(value)
					if decoded, err := base64.StdEncoding.DecodeString(written); err == nil && configuration.kind == secretKind && field == "data" {
						written = string(decoded)
					}
					if namesDatabase(key) || namesDatabase(keyMaterial.ReplaceAllString(written, "")) || databaseAddress.MatchString(written) {
						return "it reads " + shownWord(reference) + ", which names one"
					}
				}
			}
		}
	}
	return ""
}

func initImages(spec any) []any {
	var images []any
	for _, container := range list(at(spec, "initContainers")) {
		images = append(images, at(container, "image"))
	}
	return images
}

func shownWord(word string) string {
	if !plainValue.MatchString(word) || looksSecret(word) {
		return hiddenValue
	}
	return word
}

func (a *accessIndex) addConfiguration(resource *Resource) {
	if slices.Contains([]string{configMapKind, secretKind}, resource.kind) && resource.group == "" {
		a.configuration[resource.named()] = append(a.configuration[resource.named()], resource)
	}
}

package rootfs

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"slices"
	"strconv"
	"strings"
)

// Names of the parts of an image configuration that are listed entry by entry.
const (
	ConfigurationKey = "config"
	EnvironmentKey   = "Env"
	LabelsKey        = "Labels"
)

// NoValue stands for a variable that is named without a value.
const NoValue = "unset"

// buildRecords say how an image was made. What they led to is in its files
// and its other settings.
var buildRecords = []string{"container_config", "history", "rootfs"}

// Setting is one entry of an image configuration. Path holds the names on the
// way to it, such as config and User. They are kept apart, because a name can
// hold any character. Value is JSON.
type Setting struct {
	Path  []string `json:"path"`
	Value string   `json:"value"`
}

// Settings returns every entry of an image configuration, with one for each
// variable and label, also those without a value and those nobody knows. The
// result is nil if the configuration cannot be read in exactly one way.
func Settings(configuration []byte) []Setting {
	var all, started map[string]jsontext.Value
	if json.Unmarshal(configuration, &all) != nil || all == nil {
		return nil
	}
	if value, given := all[ConfigurationKey]; given && json.Unmarshal(value, &started) != nil {
		return nil
	}
	settings := []Setting{}
	for name, value := range all {
		if name != ConfigurationKey && !slices.Contains(buildRecords, name) {
			settings = append(settings, newSetting(value, name))
		}
	}
	for name, value := range started {
		switch name {
		case EnvironmentKey:
			var variables []string
			if json.Unmarshal(value, &variables) != nil {
				return nil
			}
			settings = append(settings, variableSettings(variables)...)
		case LabelsKey:
			var labels map[string]jsontext.Value
			if json.Unmarshal(value, &labels) != nil {
				return nil
			}
			for label, text := range labels {
				settings = append(settings, newSetting(text, ConfigurationKey, LabelsKey, label))
			}
		default:
			settings = append(settings, newSetting(value, ConfigurationKey, name))
		}
	}
	slices.SortFunc(settings, func(first, second Setting) int { return slices.Compare(first.Path, second.Path) })
	return settings
}

func newSetting(value jsontext.Value, path ...string) Setting {
	_ = value.Compact()
	return Setting{Path: path, Value: string(value)}
}

// variableSettings numbers a variable that is set more than once, because
// which one counts depends on who reads them.
func variableSettings(variables []string) []Setting {
	var settings []Setting
	seen := map[string]int{}
	for _, variable := range variables {
		name, value, assigned := strings.Cut(variable, "=")
		if value = strconv.Quote(value); !assigned {
			value = NoValue
		}
		path := []string{ConfigurationKey, EnvironmentKey, name}
		if seen[name]++; seen[name] > 1 {
			path = append(path, strconv.Itoa(seen[name]))
		}
		settings = append(settings, Setting{Path: path, Value: value})
	}
	return settings
}

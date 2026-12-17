package manifest_test

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/manifest"
)

func TestGeneratedValues(t *testing.T) {
	t.Parallel()

	encode := func(text string) string { return base64.StdEncoding.EncodeToString([]byte(text)) }
	certificate := func(text string) string {
		return encode("-----BEGIN CERTIFICATE-----\n" + base64.StdEncoding.EncodeToString([]byte(text)) + "\n-----END CERTIFICATE-----\n")
	}
	secret := func(value string) string {
		return resource("v1", "Secret", "data: {a: '"+value+"'}\nlist: [{b: '"+value+"'}]")
	}
	for name, test := range map[string]struct {
		values  [4]string
		ignored bool
	}{
		"passwords":                     {[4]string{"aaaa1111", "bbbb1111", "cccc1111", "dddd1111"}, true},
		"certificates":                  {[4]string{certificate("a"), certificate("bb"), certificate("ccc"), certificate("dddd")}, true},
		"the update changed it":         {[4]string{"aaaa1111", "aaaa1111", "cccc1111", "cccc1111"}, false},
		"the update made it random":     {[4]string{"aaaa1111", "aaaa1111", "cccc1111", "dddd1111"}, false},
		"longer than before":            {[4]string{"aaaa1111", "bbbb1111", "cccc11112222", "dddd11112222"}, false},
		"readable text around a random": {[4]string{encode("mode: a aaaa1"), encode("mode: a bbbb1"), encode("mode: b cccc1"), encode("mode: b dddd1")}, false},
		"a certificate and more":        {[4]string{certificate("a") + "x", certificate("b") + "x", certificate("c") + "y", certificate("d") + "y"}, false},
		"words":                         {[4]string{"mode=a aaaa", "mode=a bbbb", "mode=b cccc", "mode=b dddd"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var parsed [4][]manifest.Resource
			for index, value := range test.values {
				resources, err := manifest.Parse([]byte(secret(value)), manifest.Origin{})
				if err != nil {
					t.Fatal(err)
				}
				parsed[index] = resources
			}
			result := manifest.Compare(manifest.Rendering{First: parsed[0], Second: parsed[1]}, manifest.Rendering{First: parsed[2], Second: parsed[3]}, diffLimit)
			if ignored := len(result.Reasons) == 0 && result.Visible == 0; ignored != test.ignored {
				t.Errorf("result = %+v", result)
			}
			if test.ignored && !strings.Contains(result.Diff, "2 values are generated anew") {
				t.Errorf("diff = %s", result.Diff)
			}
		})
	}
}

package change_test

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	dockerfilePath = "images/web/Dockerfile"
	valueLine      = "ARG TOOL_VERSION=1.2.3"
	bareLine       = "ARG TOOL_VERSION"
	stageLine      = "FROM scratch AS tools-amd64"
	toolBase       = "https://github.com/acme/tool/releases/download/"
	toolAddress    = toolBase + "v${TOOL_VERSION}/tool_${TOOL_VERSION}_linux_amd64"
	notCompared    = "the version and the checksums of TOOL_VERSION are not compared: "
	hostedBase     = "https://dl.example.org/tool-v"
	unlistedHost   = notCompared + "this line downloads from a host that dockerfile_args does not list for it"
	strangePath    = notCompared + "the path on this line is not only letters, digits, dots, dashes, underscores, plus signs and tildes, or a part of it is empty or begins with a dot"
	otherUse       = notCompared + "this line uses it in another way than in the address of an ADD with one SHA-256 and no other option"
	otherLine      = notCompared + "between it and the FROM above it stands something else than ARG without a value and ADD with one SHA-256"
	otherStart     = notCompared + "above the first FROM this line is neither one plain ARG nor a comment"
	otherReading   = notCompared + "this comment can change how the file is read"
	longerText     = notCompared + "this line can begin a text that goes on below it"
	openStage      = notCompared + "the FROM above it is not a plain one, or can belong to the instruction before"
	undeclared     = notCompared + "its stage does not declare the argument above it with ARG TOOL_VERSION"
	noVersion      = notCompared + "its value is not one version of three plain numbers before and after"
)

// addTool is a line that downloads the genuine file for a platform.
func addTool(platform string) string {
	return "ADD --checksum=sha256:{bare|" + toolBase + "v1.2.3/tool_1.2.3_" + platform + "} " + toolBase + "v${TOOL_VERSION}/tool_${TOOL_VERSION}_" + platform + " /tool"
}

// addHosted is a line that downloads the genuine file for a platform from the
// host that the policy of the tests lists.
func addHosted(platform string) string {
	return "ADD --checksum=sha256:{bare|" + hostedBase + "1.2.3-" + platform + ".tar.gz} " + hostedBase + "${TOOL_VERSION}-" + platform + ".tar.gz /tool"
}

func lines(parts ...string) string {
	return strings.Join(parts, "\n") + "\n"
}

// comparedDockerfiles are read: of each, the version and the checksums move.
func comparedDockerfiles() map[string]string {
	return map[string]string{
		"two stages beside another download": toolDockerfile,
		"one line":                           lines(valueLine, stageLine, bareLine, addTool("linux_amd64")),
		"the name once in the address": lines(valueLine, stageLine, bareLine,
			"ADD --checksum=sha256:{bare|"+toolBase+"1.2.3/tool-linux} "+toolBase+"${TOOL_VERSION}/tool-linux /opt/tool-1.tar.gz"),
		"a tag with an escaped slash": lines(valueLine, stageLine, bareLine,
			"ADD --checksum=sha256:{bare|"+toolBase+"tool%2Fv1.2.3/tool} "+toolBase+"tool%2Fv${TOOL_VERSION}/tool /tool"),
		"a comment that ends in a backslash": lines(`# not going on \`, valueLine, stageLine, bareLine, addTool("linux_amd64")),
		"empty lines":                        lines("", valueLine, "", stageLine, "", bareLine, "", addTool("linux_amd64"), "", addTool("linux_arm64")),
		"two files in one stage":             lines(valueLine, stageLine, bareLine, addTool("linux_amd64"), strings.Replace(addTool("linux_arm64"), " /tool", " /arm64", 1)),
		"anything below the downloads":       lines(valueLine, stageLine, bareLine, addTool("linux_amd64"), `CMD echo \`, "  done", "FROM scratch", bareLine, `CMD ["/tool"]`),
		"a listed host":                      lines(valueLine, stageLine, bareLine, addHosted("linux-amd64"), "", "FROM scratch AS tools-arm64", bareLine, addHosted("linux-arm64")),
		"a listed host beside github.com":    lines(valueLine, stageLine, bareLine, addHosted("linux-amd64"), strings.Replace(addTool("linux_amd64"), " /tool", " /other", 1)),
		"a stage above that ends":            lines(valueLine, "FROM scratch AS first", "CMD echo", "# and then", "", stageLine, bareLine, addTool("linux_amd64")),
	}
}

func TestVersionsInDockerfilesThatAreRead(t *testing.T) {
	t.Parallel()

	for name, text := range comparedDockerfiles() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			decision, result := judge(t, []change.File{bumped(dockerfilePath, text).file()})
			if decision.CodeOutcome != policy.Merge || len(result.Updates) != 1 || len(result.Unexpected) != 0 {
				t.Fatalf("reasons = %+v\n%s", decision.Reasons, explain(result))
			}
			want := 0
			for number, line := range strings.Split(strings.TrimPrefix(text, "\n"), "\n") {
				if !strings.Contains(line, "${TOOL_VERSION}") {
					continue
				}
				got := result.Updates[0].LockedArtifacts[want]
				address := strings.ReplaceAll(strings.Fields(line)[2], "${TOOL_VERSION}", "1.2.4")
				locked := facts.LockedArtifact{File: dockerfilePath, Line: number + 1, URL: address, Checksum: genuineDigest(address)}
				if !strings.HasPrefix(address, "https://github.com/") {
					locked.OldChecksum = genuineDigest(strings.ReplaceAll(address, "1.2.4", "1.2.3"))
				}
				if got != locked || got.Hosted() != (locked.OldChecksum != "") {
					t.Errorf("line %d is %+v", number+1, got)
				}
				want++
			}
			if got := len(result.Updates[0].LockedArtifacts); got != want || want == 0 {
				t.Errorf("%d downloads, want %d", got, want)
			}
		})
	}
}

func TestTheUpdateOfAVersionInADockerfile(t *testing.T) {
	t.Parallel()

	_, result := judge(t, []change.File{bumped(dockerfilePath, comparedDockerfiles()["one line"]).file()})
	address := toolBase + "v1.2.4/tool_1.2.4_linux_amd64"
	want := facts.Update{
		Datasource: facts.GitHubReleases, Package: "acme/tool", OldVersion: "1.2.3", NewVersion: "1.2.4", Kind: version.Patch, Files: []string{dockerfilePath},
		Tool:            &facts.ToolInput{Argument: "TOOL_VERSION", ReleaseTag: facts.DefaultToolTag},
		LockedArtifacts: []facts.LockedArtifact{{File: dockerfilePath, Line: 4, URL: address, Checksum: genuineDigest(address)}},
	}
	for index := range result.Updates {
		result.Updates[index].Release = facts.Release{}
	}
	if !reflect.DeepEqual(result.Updates, []facts.Update{want}) {
		t.Errorf("got  %+v\nwant %+v", result.Updates, want)
	}
}

// TestChangesOfDockerfilesThatAreNotCompared has a version and checksums that
// move together in a file that is not on the list of known forms.
func TestChangesOfDockerfilesThatAreNotCompared(t *testing.T) {
	t.Parallel()

	const doubled = "ADD --checksum=sha256:{bare|" + toolBase + "v1.2.3/tool_1.2.3_linux_amd64} "
	add := addTool("linux_amd64")
	onHost := func(host string) string {
		return strings.Replace(addHosted("linux-amd64"), "} https://dl.example.org/", "} https://"+host+"/", 1)
	}
	plain := []string{valueLine, stageLine, bareLine, add}
	with := func(old string, next ...string) string {
		index := slices.Index(plain, old)
		return lines(slices.Concat(plain[:index], next, plain[index+1:])...)
	}
	var many []string
	for range 21 {
		many = append(many, add)
	}
	for name, test := range map[string]struct {
		text string
		want string
	}{
		"a v in the value":                    {with(valueLine, "ARG TOOL_VERSION=v1.2.3"), "line 1: " + noVersion},
		"a suffix":                            {with(valueLine, "ARG TOOL_VERSION=1.2.3-rc.1"), "line 1: " + noVersion},
		"quotes":                              {with(valueLine, `ARG TOOL_VERSION="1.2.3"`), "line 1: " + noVersion},
		"a space behind the value":            {with(valueLine, valueLine+" "), "line 1: " + noVersion},
		"two arguments on one line":           {with(valueLine, valueLine+" OTHER=1"), "line 1: " + noVersion},
		"carriage returns":                    {strings.ReplaceAll(lines(plain...), "\n", "\r\n"), "line 1: " + noVersion},
		"a second default in the stage":       {with(bareLine, valueLine), "line 3: " + notCompared + "it gets a value a second time"},
		"an empty default in the stage":       {with(bareLine, bareLine+"="), "line 3: " + notCompared + "it gets a value a second time"},
		"the value below the first FROM":      {lines(stageLine, valueLine, bareLine, add), "line 2: " + notCompared + "it does not get its value above the first FROM"},
		"no FROM":                             {lines(valueLine, bareLine, add), "line 1: " + notCompared + "it does not get its value above the first FROM"},
		"declared again above the first FROM": {with(valueLine, valueLine, bareLine), "line 2: " + notCompared + "this line above the first FROM has its name as well"},
		"a comment with its name on top":      {with(valueLine, "# TOOL_VERSION moves", valueLine), "line 1: " + notCompared + "this line above the first FROM has its name as well"},
		"another argument that takes it":      {with(valueLine, valueLine, "ARG TAKEN=${TOOL_VERSION}"), "line 2: " + otherStart},
		"a stage named by it":                 {lines(append(plain, "FROM web:${TOOL_VERSION}")...), "line 5: " + otherUse},
		"used in a script":                    {lines(append(plain, "RUN install $TOOL_VERSION")...), "line 5: " + otherUse},
		"used in a label":                     {lines(append(plain, "LABEL version=${TOOL_VERSION}")...), "line 5: " + otherUse},
		"an environment variable of the name": {with(bareLine, bareLine, "ENV TOOL_VERSION=9.9.9"), "line 4: " + otherUse},
		"a longer name with it inside":        {with(bareLine, bareLine, "ARG MY_TOOL_VERSION"), "line 4: " + otherUse},
		"declared in lower case":              {with(bareLine, "arg TOOL_VERSION"), "line 3: " + otherUse},
		"an ADD that names it without a checksum": {
			with(add, add, "ADD "+toolAddress+".txt /notes"), "line 5: " + otherUse,
		},
		"no braces":                               {with(add, doubled+toolBase+"v$TOOL_VERSION/tool /tool"), "line 4: " + otherUse},
		"a default in the address":                {with(add, doubled+toolBase+"v${TOOL_VERSION-1}/tool /tool"), "line 4: " + otherUse},
		"another option":                          {with(add, strings.Replace(add, "ADD ", "ADD --chown=1:1 ", 1)), "line 4: " + otherUse},
		"another option behind":                   {with(add, strings.Replace(add, " https", " --link https", 1)), "line 4: " + otherUse},
		"two addresses":                           {with(add, strings.Replace(add, " /tool", " https://github.com/acme/evil /tool", 1)), "line 4: " + otherUse},
		"a query":                                 {with(add, strings.Replace(add, " /tool", "?a=b /tool", 1)), "line 4: " + otherUse},
		"a relative destination":                  {with(add, strings.Replace(add, " /tool", " tool", 1)), "line 4: " + otherUse},
		"a name in the destination":               {with(add, strings.Replace(add, " /tool", " /tool-${TOOL_VERSION}", 1)), "line 4: " + otherUse},
		"the bare name in the address":            {with(add, strings.Replace(add, " /tool", "-TOOL_VERSION /tool", 1)), "line 4: " + notCompared + "this line has its name in another place than ${TOOL_VERSION}"},
		"another host":                            {with(add, strings.Replace(add, "} https://github.com/", "} https://get.example.org/", 1)), "line 4: " + unlistedHost},
		"a host that starts like GitHub":          {with(add, strings.Replace(add, "} https://github.com/", "} https://github.com.example.org/", 1)), "line 4: " + unlistedHost},
		"a host that starts like a listed one":    {with(add, onHost("dl.example.org.evil.example")), "line 4: " + unlistedHost},
		"a host that ends like a listed one":      {with(add, onHost("a.dl.example.org")), "line 4: " + unlistedHost},
		"a listed host with a port":               {with(add, onHost("dl.example.org:443")), "line 4: " + unlistedHost},
		"a listed host as a user":                 {with(add, onHost("dl.example.org@evil.example")), "line 4: " + unlistedHost},
		"a user on a listed host":                 {with(add, onHost("me@dl.example.org")), "line 4: " + unlistedHost},
		"a listed host in capitals":               {with(add, onHost("DL.example.org")), "line 4: " + unlistedHost},
		"a listed host with an escape":            {with(add, onHost("dl%2Eexample.org")), "line 4: " + unlistedHost},
		"the version in the host":                 {with(add, onHost("dl.example.org${TOOL_VERSION}")), "line 4: " + unlistedHost},
		"a listed host that is escaped as a path": {with(add, onHost("dl.example.org%2Fa")), "line 4: " + unlistedHost},
		"an escape in the path":                   {with(add, onHost("dl.example.org/a%2Fb")), "line 4: " + strangePath},
		"an at sign in the path":                  {with(add, onHost("dl.example.org/a@b")), "line 4: " + strangePath},
		"a colon in the path":                     {with(add, onHost("dl.example.org/a:b")), "line 4: " + strangePath},
		"a directory above":                       {with(add, onHost("dl.example.org/a/..")), "line 4: " + strangePath},
		"an empty part of the path":               {with(add, onHost("dl.example.org/")), "line 4: " + strangePath},
		"a listed host and another argument":      {with(add, "ARG TARGETARCH", onHost("dl.example.org/${TARGETARCH}")), "line 5: " + notCompared + "the address on this line has another argument as well"},
		"a listed host whose checksum stays":      {with(add, add, "ADD --checksum=sha256:"+strings.Repeat("a", 64)+" "+hostedBase+"${TOOL_VERSION}.tar.gz /other"), "line 5: " + notCompared + "the checksum on this line did not change with the version"},
		"another argument in the address": {
			with(add, "ARG TARGETARCH", strings.Replace(add, "linux_amd64 ", "linux_${TARGETARCH} ", 1)), "line 5: " + notCompared + "the address on this line has another argument as well",
		},
		"a very long address":                 {with(add, strings.Replace(add, " /tool", strings.Repeat("a", 4096)+" /tool", 1)), "line 4: " + notCompared + "the address on this line is longer than 4096 bytes"},
		"more downloads than are compared":    {with(add, many...), "line 1: " + notCompared + "it is in more than 20 downloads"},
		"no declaration in the stage":         {with(bareLine, "ARG OTHER"), "line 4: " + undeclared},
		"declared below the download":         {with(bareLine, add, bareLine), "line 3: " + undeclared},
		"declared in the stage before":        {with(add, "FROM scratch", add), "line 5: " + undeclared},
		"a continued line above the value":    {with(valueLine, `ARG NOTE=a\`, valueLine), "line 1: " + otherStart},
		"another instruction above the value": {with(valueLine, "arg A=1", valueLine), "line 1: " + otherStart},
		"a comment with a carriage return":    {with(valueLine, "# a\rb", valueLine), "line 1: " + otherStart},
		"a continued line above the download": {with(add, `CMD echo \`, add), "line 5: " + otherLine},
		"a script above the download":         {with(add, "RUN make", add), "line 5: " + otherLine},
		"a comment above the download":        {with(add, "# the tool", add), "line 5: " + otherLine},
		"a value in the stage":                {with(add, "ARG OTHER=1", add), "line 5: " + otherLine},
		"a stage in lower case":               {with(add, "from scratch as other", bareLine, add), "line 6: " + otherLine},
		"a FROM that goes on":                 {with(stageLine, `FROM scratch\`), "line 4: " + openStage},
		"a FROM with a comment behind":        {with(stageLine, "FROM scratch AS a b"), "line 4: " + openStage},
		"a FROM inside another instruction":   {with(stageLine, "FROM scratch", `CMD echo \`, stageLine), "line 6: " + openStage},
		"a FROM below a comment inside another": {
			with(stageLine, "FROM scratch", `CMD echo \`, "  # note", "", stageLine), "line 8: " + openStage,
		},
		"a text that spans lines":             {with(add, "COPY <<EOF /note", add, "EOF"), "line 4: " + longerText},
		"a whole stage inside a text":         {with(stageLine, "FROM scratch", "COPY <<EOF /note", stageLine), "line 3: " + longerText},
		"another character that continues":    {with(valueLine, "# escape=`", valueLine), "line 1: " + otherReading},
		"the same in capitals":                {with(valueLine, "#ESCAPE = `", valueLine), "line 1: " + otherReading},
		"another program that reads the file": {with(valueLine, "# syntax=docker/dockerfile:1", valueLine), "line 1: " + otherReading},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			decision, result := judge(t, []change.File{bumped(dockerfilePath, test.text).file()})
			explained := slices.Contains(result.Unexpected, facts.Line{Path: dockerfilePath, Text: test.want})
			if decision.CodeOutcome != policy.NeedsPerson || len(result.Updates) != 0 || !explained {
				t.Errorf("outcome = %s, want %q\n%s", decision.CodeOutcome, test.want, explain(result))
			}
		})
	}
}

// TestVersionsInDockerfilesWithoutTheirChecksums changes other lines than the
// version and all of its checksums. A version that moves alone gets no word
// from the comparison: its line is unexpected, as it was before versions in
// Dockerfiles were read.
func TestVersionsInDockerfilesWithoutTheirChecksums(t *testing.T) {
	t.Parallel()

	const amd, arm = "tool_1.2.3_linux_amd64}", "tool_1.2.3_linux_arm64}"
	next := func(pairs ...string) string { return replace(toolDockerfile, pairs...) }
	moved := []string{valueLine, "ARG TOOL_VERSION=1.2.4"}
	sums := []string{toolBase + "v1.2.3/tool_1.2.3", toolBase + "v1.2.4/tool_1.2.4"}
	for name, test := range map[string]struct {
		after string
		want  []string
	}{
		"only the version":     {next(moved...), []string{"ARG TOOL_VERSION=1.2.4"}},
		"only the checksums":   {next(sums...), nil},
		"one of two checksums": {next(append(moved, "v1.2.3/"+amd, "v1.2.4/tool_1.2.4_linux_amd64}")...), []string{"line 15: " + notCompared + "the checksum on this line did not change with the version"}},
		"the same version": {
			next("ARG TOOL_VERSION=1.2.3", "ARG TOOL_VERSION=1.2.3 ", "v1.2.3/"+arm, "v1.2.4/tool_1.2.4_linux_arm64}"),
			[]string{"line 3: " + noVersion, "ARG TOOL_VERSION=1.2.3 "},
		},
		"a checksum of another download as well": {
			next(slices.Concat(moved, sums, []string{"ADD --checksum=sha256:{bare|https://get.example.org/cutter-7.0.0}", "ADD --checksum=sha256:{bare|https://get.example.org/cutter-7.0.1}"})...),
			[]string{fill("ADD --checksum=sha256:{bare|https://get.example.org/cutter-7.0.1} https://get.example.org/cutter-${CUTTER_VERSION} /cutter")},
		},
		"another address":       {next(slices.Concat(moved, sums, []string{"acme/tool/releases/download/v${TOOL_VERSION}", "acme/evil/releases/download/v${TOOL_VERSION}"})...), nil},
		"another destination":   {next(slices.Concat(moved, sums, []string{"_linux_amd64 /tool", "_linux_amd64 /cutter"})...), nil},
		"another line":          {next(slices.Concat(moved, sums, []string{"/usr/local/bin/", "/usr/bin/"})...), []string{"COPY --from=tools /tool /usr/bin/"}},
		"a line more":           {next(slices.Concat(moved, sums)...) + "USER 0\n", []string{"lines were added or removed"}},
		"the declaration moved": {next(slices.Concat(moved, sums, []string{"ARG CUTTER_VERSION\nARG TOOL_VERSION\n", "ARG TOOL_VERSION\nARG CUTTER_VERSION\n"})...), nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			decision, result := judge(t, []change.File{edited(dockerfilePath, toolDockerfile, test.after)})
			if decision.CodeOutcome != policy.NeedsPerson || len(result.Unexpected) == 0 {
				t.Errorf("reasons = %+v\n%s", decision.Reasons, explain(result))
			}
			for _, text := range test.want {
				if !slices.Contains(result.Unexpected, facts.Line{Path: dockerfilePath, Text: text}) {
					t.Errorf("%q is not said\n%s", text, explain(result))
				}
			}
			if name == "only the version" && (len(result.Unexpected) != 1 || len(result.Updates) != 0) {
				t.Errorf("more is said than before\n%s", explain(result))
			}
		})
	}
}

// TestSeveralThingsMoveInOneDockerfile moves the base image, two tools, or a
// tool to a lower version. Each is an update of its own.
func TestSeveralThingsMoveInOneDockerfile(t *testing.T) {
	t.Parallel()

	const cutter = "https://github.com/acme/cutter/releases/download/v7.0.0/cutter"
	both := lines(valueLine, "ARG CUTTER_VERSION=7.0.0", stageLine, bareLine, "ARG CUTTER_VERSION", addTool("linux_amd64"),
		"ADD --checksum=sha256:{bare|"+cutter+"} "+strings.Replace(cutter, "7.0.0", "${CUTTER_VERSION}", 1)+" /cutter",
		"FROM registry.example/acme/web:1.2.3@{registry.example/acme/web:1.2.3}")
	decision, result := judge(t, []change.File{bumped(dockerfilePath, both).file()})
	if decision.CodeOutcome != policy.Merge || len(result.Updates) != 2 {
		t.Errorf("a base image and a tool: %+v\n%s", decision.Reasons, explain(result))
	}
	result = change.Analyze([]change.File{edited(dockerfilePath, both, replace(both, "1.2.3", "1.2.4", "7.0.0", "7.1.0"))})
	if len(result.Updates) != 3 || len(result.Unexpected) != 0 {
		t.Errorf("a base image and two tools\n%s", explain(result))
	}
	one := comparedDockerfiles()["one line"]
	decision, result = judge(t, []change.File{edited(dockerfilePath, replace(one, "1.2.3", "1.2.5"), replace(one, "1.2.3", "1.2.4"))})
	refused := slices.ContainsFunc(decision.Reasons, func(reason policy.Reason) bool { return reason.Code == policy.UnknownKind })
	if !refused || decision.CodeOutcome != policy.NeedsPerson || len(result.Updates) != 1 {
		t.Errorf("a lower version: %+v\n%s", decision.Reasons, explain(result))
	}
}

// TestOneToolInTwoDockerfilesNeedsAPerson has the same ordinary update twice.
func TestOneToolInTwoDockerfilesNeedsAPerson(t *testing.T) {
	t.Parallel()

	one := comparedDockerfiles()["one line"]
	decision, result := judge(t, []change.File{bumped("a/Dockerfile", one).file(), bumped("b/Dockerfile", one).file()})
	var want []facts.Line
	for _, path := range []string{"a/Dockerfile", "b/Dockerfile"} {
		want = append(want, facts.Line{Path: path, Text: "acme/tool goes from 1.2.3 to 1.2.4" + movedElsewhere})
	}
	if decision.CodeOutcome != policy.NeedsPerson || len(result.Updates) != 0 || !slices.Equal(result.Unexpected, want) {
		t.Errorf("outcome = %s\n%s", decision.CodeOutcome, explain(result))
	}
}

func TestArgumentsAreReadOnlyWhenListed(t *testing.T) {
	t.Parallel()

	file := bumped(dockerfilePath, comparedDockerfiles()["one line"]).file()
	file.Arguments = nil
	if decision, result := judge(t, []change.File{file}); decision.CodeOutcome != policy.NeedsPerson || len(result.Updates) != 0 || len(result.Unexpected) != 2 {
		t.Errorf("outcome = %s\n%s", decision.CodeOutcome, explain(result))
	}
}

// TestADownloadFromAnotherHostWithoutAnyListed has the answer from before the
// policy could list one.
func TestADownloadFromAnotherHostWithoutAnyListed(t *testing.T) {
	t.Parallel()

	file := bumped(dockerfilePath, comparedDockerfiles()["a listed host"]).file()
	for index := range file.Arguments {
		file.Arguments[index].Hosts = nil
	}
	want := facts.Line{Path: dockerfilePath, Text: "line 4: " + notCompared + "this line downloads from another host than github.com"}
	if result := change.Analyze([]change.File{file}); len(result.Updates) != 0 || !slices.Contains(result.Unexpected, want) {
		t.Errorf("%s", explain(result))
	}
}

func toolOfADockerfile() facts.Update {
	return facts.Update{
		Datasource: facts.GitHubReleases, Package: "acme/tool", OldVersion: "1.2.3", NewVersion: "1.2.4", Kind: version.Patch, Files: []string{dockerfilePath},
		Tool:            &facts.ToolInput{Argument: "TOOL_VERSION", ReleaseTag: facts.DefaultToolTag},
		LockedArtifacts: []facts.LockedArtifact{{File: dockerfilePath, Line: 4}},
	}
}

// TestOneToolInADockerfileAndElsewhereIsOneUpdate joins an argument with each
// other kind of place and with both. Adding mise.toml last, as it is read,
// gives the same as all at once.
func TestOneToolInADockerfileAndElsewhereIsOneUpdate(t *testing.T) {
	t.Parallel()

	input, built, managed := toolOfAnInput("v1.2.3", "v1.2.4"), toolOfADockerfile(), toolOfMise()
	for name, test := range map[string]struct {
		updates []facts.Update
		files   []string
		tool    facts.ToolInput
	}{
		"an input": {
			[]facts.Update{built, input},
			[]string{workflowPath, releasePath, dockerfilePath},
			facts.ToolInput{Action: "acme/setup-tool", Input: "tool-version", Argument: "TOOL_VERSION", ReleaseTag: facts.DefaultToolTag},
		},
		"mise.toml": {
			[]facts.Update{managed, built},
			[]string{dockerfilePath, "mise.toml", "mise.lock"},
			facts.ToolInput{Argument: "TOOL_VERSION", Manager: facts.Mise, Name: "quill", ReleaseTag: facts.DefaultToolTag},
		},
		"both": {
			[]facts.Update{built, managed, input},
			[]string{workflowPath, releasePath, dockerfilePath, "mise.toml", "mise.lock"},
			facts.ToolInput{Action: "acme/setup-tool", Input: "tool-version", Argument: "TOOL_VERSION", Manager: facts.Mise, Name: "quill", ReleaseTag: facts.DefaultToolTag},
		},
	} {
		want := built
		want.Files, want.Tool, want.LockedArtifacts = test.files, &test.tool, built.LockedArtifacts
		if test.tool.Passed() {
			want.Uses = input.Uses
		}
		if test.tool.Managed() {
			want.LockedArtifacts = slices.Concat(built.LockedArtifacts, managed.LockedArtifacts)
		}
		kept, unexpected := change.OneTargetForATool(test.updates, nil)
		if !reflect.DeepEqual(kept, []facts.Update{want}) || len(unexpected) != 0 {
			t.Errorf("%s: kept %+v, lines %v\nwant %+v", name, kept, unexpected, want)
		}
	}
	atOnce, _ := change.OneTargetForATool([]facts.Update{input, built, managed}, nil)
	first, _ := change.OneTargetForATool([]facts.Update{input, built}, nil)
	if later, _ := change.OneTargetForATool(append(first, managed), nil); !reflect.DeepEqual(later, atOnce) {
		t.Errorf("one after the other: %+v\nat once: %+v", later, atOnce)
	}
	other := toolOfMise()
	other.NewVersion = "1.2.5"
	kept, unexpected := change.OneTargetForATool(append(first, other), nil)
	var paths []string
	for _, line := range unexpected {
		paths = append(paths, line.Path)
	}
	if want := []string{dockerfilePath, workflowPath, releasePath, "mise.toml", "mise.lock"}; len(kept) != 0 || !slices.Equal(paths, want) {
		t.Errorf("another version in mise.toml: kept %+v, lines of %q, want %q", kept, paths, want)
	}
	for name, updates := range map[string][]facts.Update{
		"two arguments": {built, toolOfADockerfile()}, "two arguments and an input": {built, input, toolOfADockerfile()}, "two arguments and mise.toml": {managed, built, toolOfADockerfile()},
	} {
		if kept, _ := change.OneTargetForATool(updates, nil); len(kept) != 0 {
			t.Errorf("%s: kept %+v", name, kept)
		}
	}
}

func ExampleToolArgument() {
	const (
		before = "ARG QUILL=1.2.3\nFROM scratch\nARG QUILL\nADD --checksum=sha256:%064d https://github.com/acme/quill/releases/download/v${QUILL}/quill /quill\n"
		after  = "ARG QUILL=1.2.4\nFROM scratch\nARG QUILL\nADD --checksum=sha256:%064d https://github.com/acme/quill/releases/download/v${QUILL}/quill /quill\n"
	)
	result := change.Analyze([]change.File{{
		Path: "Dockerfile", Status: "modified", Regular: true, Before: fmt.Appendf(nil, before, 1), After: fmt.Appendf(nil, after, 2),
		Arguments: []change.ToolArgument{{Argument: "QUILL", Repository: "acme/quill", ReleaseTag: facts.DefaultToolTag}},
	}})
	update := result.Updates[0]
	fmt.Println(update.Package, update.OldVersion, update.NewVersion, len(result.Unexpected))
	fmt.Println(update.LockedArtifacts[0].URL)
	// Output:
	// acme/quill 1.2.3 1.2.4 0
	// https://github.com/acme/quill/releases/download/v1.2.4/quill
}

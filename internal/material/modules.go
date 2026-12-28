package material

const (
	moduleElsewhere   = "the module is not on github.com and module_sources names no repository for it, so no repository is known that publishes its releases"
	moduleOtherGitHub = "release notes of a module are read only from github.com itself, and peephole is set up for another GitHub"
	moduleMoved       = "the repository of the module has another name today"
	modulePrivate     = "the repository of the module is not public"
	moduleNotReleased = "the version of the module is not a plain release such as v1.2.3, so no release notes can be found for it"
)

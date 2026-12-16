# peephole

Reviews dependency update pull requests and decides which are safe to merge. Works with doorstep.

## Setup

Install the Go version in `go.mod` and [golangci-lint](https://golangci-lint.run/welcome/install/), then:
```bash
go run .
```

## Contributing

### Setup Git Hooks (Optional)

All linting is done in CI, however, if you want to run it locally, you can use prek as documented below.

```bash
uvx prek install
```

### Running Tests
```bash
go test -race ./...
```
CI fails if coverage drops below 95%; check it with `go test -cover ./...`.

### Linting
```bash
go vet ./...
golangci-lint run
```

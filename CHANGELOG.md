# Changelog

All notable changes to the EzClassify Go SDK (`github.com/ezclassify/sdk-go`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0-rc.0]

`github.com/ezclassify/sdk-go` is the Go client for the EzClassify REST API. It
needs Go 1.26.12 or newer.

With it an application can validate a marking, combine several markings into
one, scan text with a guide, translate between schemes, and check whether a
person may read marked content.

```sh
go get github.com/ezclassify/sdk-go@v1.0.0-rc.0
```

To try it, start the Developer Runtime. It needs no license file and serves
built-in sample rules:

```sh
docker run --rm -p 127.0.0.1:3000:8080 ghcr.io/ezclassify/dev:1.0.0-rc.0
```

Documentation: [Go Client](https://ezclassify.com/docs/sdk-clients/go)

Things to know:

- The client contains no engine. It needs a running EzClassify Runtime.
- An access check on a marking that is not valid returns an error and no
  decision. Withhold the content when it does.

## [1.0.0]

The first official release. An Apache-licensed HTTP client for a licensed
EzClassify REST runtime, importable as `github.com/ezclassify/sdk-go` with
package name `ezclassify`. It contains generated wire models and client
ergonomics, not the proprietary engine or enterprise content. It records a
person's decision on a guide finding with `Document.Decide`.

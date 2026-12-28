# Changelog

All notable changes to the EzClassify Go SDK (`github.com/ezclassify/sdk-go`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0-rc.1]

Release candidate of `github.com/ezclassify/sdk-go`, the Go HTTP client for an
EzClassify REST deployment.

- `Assertion.Refused` is true on every assertion in the result for a marking that
  was not valid or was not read completely. Pass assertions on unchanged so the
  mark stays with them. An access check given one returns an error, not a
  decision.
- `AggregateExplanation.LeftOut` lists the concepts that were left out of a
  combined marking.
- `FormatView.Phrases` lists the values a format writes together under a name or
  written form of their own, with the text it writes.

These are added pointer fields. Code that builds the structs with field names
compiles unchanged.

## [1.0.0-rc.0]

First release candidate of `github.com/ezclassify/sdk-go`. The module
provides a Go HTTP client and generated wire models in package `ezclassify`.

## [1.0.0]

The first public release. An Apache-licensed HTTP client for a licensed
EzClassify REST runtime, importable as `github.com/ezclassify/sdk-go` with
package name `ezclassify`. It contains generated wire models and client
ergonomics, not the proprietary engine or enterprise content. It records a
person's decision on a guide finding with `Document.Decide`.

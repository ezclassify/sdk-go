# Changelog

All notable changes to the EzClassify Go SDK (`github.com/ezclassify/sdk-go`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0-rc.0]

`github.com/ezclassify/sdk-go` is the Go client for the EzClassify REST API. The
module provides an HTTP client and generated wire models in package `ezclassify`.
It contains no engine: the server makes every marking and access decision.

- Pass assertions on unchanged. `Assertion.Refused` is true on every assertion in
  the result for a marking that was not valid or was not read completely. An access
  check given one returns an error, not a decision.
- `AggregateExplanation.LeftOut` lists the concepts that were left out of a
  combined marking.
- `FormatView.Phrases` lists, as `FormatPhrase` values, what a format writes
  together under a name or written form of its own, with the text it writes.

`Refused`, `LeftOut` and `Phrases` are pointers and are nil when the server sends
no value.

## [1.0.0]

The first official release. An Apache-licensed HTTP client for a licensed
EzClassify REST runtime, importable as `github.com/ezclassify/sdk-go` with
package name `ezclassify`. It contains generated wire models and client
ergonomics, not the proprietary engine or enterprise content. It records a
person's decision on a guide finding with `Document.Decide`.

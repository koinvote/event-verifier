// Package config is not the Koinvote backend's configuration. It declares
// only the types and fields that the byte-for-byte copies under
// internal/pkg read, so that those copies compile unchanged.
package config

type Config struct{ Bitcoin Bitcoin }
type Bitcoin struct{ Network string }

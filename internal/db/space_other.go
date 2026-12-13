//go:build !linux && !darwin

package db

func availableBytes(dir string) int64 { return -1 }

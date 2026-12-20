//go:build !linux

package diagnostic

func liveLinkMedium(string) LinkMedium { return LinkMediumUnknown }

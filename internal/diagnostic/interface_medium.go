package diagnostic

// LinkMedium is positive local evidence for the interface shown by the live
// view, not a route, association, link-health finding, or exported field.
type LinkMedium uint8

const (
	LinkMediumUnknown LinkMedium = iota
	LinkMediumWiFi
	LinkMediumEthernet
	LinkMediumTunnel
)

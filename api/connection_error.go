package api

// ConnectionError means no usable response arrived: timeout, DNS, connection refused, TLS failure, or an answer that is
// not one of the API (e.g. the page of a proxy). Cause is the original error.
type ConnectionError struct {
	Cause              error
	isUnreadableAnswer bool
}

func (e *ConnectionError) Error() string {
	if e.isUnreadableAnswer {
		return "TrustComponent API answer could not be read: " + e.Cause.Error()
	}
	return "TrustComponent API not reachable: " + e.Cause.Error()
}

func (e *ConnectionError) Unwrap() error { return e.Cause }

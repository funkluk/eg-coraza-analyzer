package model

// ContentTypeRule is CRS 920420 ("Request content type is not allowed by
// policy"). Its false-positive fix is special: disable the rule and tell Coraza
// how to handle the body, via a per-path Remediation.
const ContentTypeRule = "920420"

// MethodEnforcementRule is CRS 911100 (HTTP method not in tx.allowed_methods),
// also handled specially in the export.
const MethodEnforcementRule = "911100"

// Remediation is the body-handling choice for a 920420 exception on a path.
type Remediation int

const (
	RemNone Remediation = iota
	RemJSON
	RemXML
	RemURLENCODED
	RemMULTIPART
	RemBodyAccessOff
)

// Ctl returns the seclang ctl directive that applies the remediation (after the
// rule itself is removed). Empty for RemNone.
func (r Remediation) Ctl() string {
	switch r {
	case RemJSON:
		return "ctl:requestBodyProcessor=JSON"
	case RemXML:
		return "ctl:requestBodyProcessor=XML"
	case RemURLENCODED:
		return "ctl:requestBodyProcessor=URLENCODED"
	case RemMULTIPART:
		return "ctl:requestBodyProcessor=MULTIPART"
	case RemBodyAccessOff:
		return "ctl:requestBodyAccess=off"
	default:
		return ""
	}
}

// Label is a short human-readable name for the remediation.
func (r Remediation) Label() string {
	switch r {
	case RemJSON:
		return "JSON"
	case RemXML:
		return "XML"
	case RemURLENCODED:
		return "URLENCODED"
	case RemMULTIPART:
		return "MULTIPART"
	case RemBodyAccessOff:
		return "body access off"
	default:
		return "unset"
	}
}

type remKey struct{ vhost, path string }

// RemediationSet records the per-path body-handling choice for 920420
// exceptions. In-memory only, like FPSet/ReviewSet.
type RemediationSet struct {
	m map[remKey]Remediation
}

// NewRemediationSet returns an empty set.
func NewRemediationSet() *RemediationSet {
	return &RemediationSet{m: map[remKey]Remediation{}}
}

// Set records the remediation for a (vhost, path).
func (s *RemediationSet) Set(vhost, path string, r Remediation) {
	if r == RemNone {
		delete(s.m, remKey{vhost, path})
		return
	}
	s.m[remKey{vhost, path}] = r
}

// Get returns the remediation for a (vhost, path), or RemNone if unset.
func (s *RemediationSet) Get(vhost, path string) Remediation {
	return s.m[remKey{vhost, path}]
}

// Count returns the number of paths with a remediation set.
func (s *RemediationSet) Count() int { return len(s.m) }

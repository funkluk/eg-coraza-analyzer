package model

// fpKey uniquely identifies a marked false-positive at violation granularity.
type fpKey struct {
	requestID string
	ruleID    string
	name      string
	key       string
}

// FPSet is the in-memory set of violations marked as false positives. Marks do
// not survive the process (in-memory only, by design).
type FPSet struct {
	marks map[fpKey]struct{}
}

// NewFPSet returns an empty mark set.
func NewFPSet() *FPSet {
	return &FPSet{marks: map[fpKey]struct{}{}}
}

func key(r *Request, v Violation) fpKey {
	return fpKey{requestID: r.ID, ruleID: v.RuleID, name: v.Match.Name, key: v.Match.Key}
}

// IsMarked reports whether a specific violation on a request is marked.
func (s *FPSet) IsMarked(r *Request, v Violation) bool {
	_, ok := s.marks[key(r, v)]
	return ok
}

// Toggle flips the mark on a single violation and returns the new state.
func (s *FPSet) Toggle(r *Request, v Violation) bool {
	k := key(r, v)
	if _, ok := s.marks[k]; ok {
		delete(s.marks, k)
		return false
	}
	s.marks[k] = struct{}{}
	return true
}

// MarkRequest marks every violation on a request as a false positive.
func (s *FPSet) MarkRequest(r *Request) {
	for _, v := range r.Violations {
		s.marks[key(r, v)] = struct{}{}
	}
}

// RequestFullyMarked reports whether all of a request's violations are marked
// (and it has at least one).
func (s *FPSet) RequestFullyMarked(r *Request) bool {
	if len(r.Violations) == 0 {
		return false
	}
	for _, v := range r.Violations {
		if _, ok := s.marks[key(r, v)]; !ok {
			return false
		}
	}
	return true
}

// MarkPath marks every violation on every request in a path group.
func (s *FPSet) MarkPath(g *PathGroup) {
	for _, r := range g.Requests {
		s.MarkRequest(r)
	}
}

// Count returns the number of marked violations.
func (s *FPSet) Count() int { return len(s.marks) }

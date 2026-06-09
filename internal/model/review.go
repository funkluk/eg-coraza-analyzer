package model

// ReviewSet tracks which requests the operator has already analyzed, so a noisy
// log can be worked through methodically. It is independent of FPSet: "analyzed"
// means "I've looked at this", whereas a false-positive mark means "generate an
// exception for this". In-memory only, like FPSet.
type ReviewSet struct {
	analyzed map[string]struct{} // by request ID
}

// NewReviewSet returns an empty review set.
func NewReviewSet() *ReviewSet {
	return &ReviewSet{analyzed: map[string]struct{}{}}
}

// IsAnalyzed reports whether a request has been marked analyzed.
func (s *ReviewSet) IsAnalyzed(r *Request) bool {
	_, ok := s.analyzed[r.ID]
	return ok
}

// Toggle flips the analyzed state of a request and returns the new state.
func (s *ReviewSet) Toggle(r *Request) bool {
	if _, ok := s.analyzed[r.ID]; ok {
		delete(s.analyzed, r.ID)
		return false
	}
	s.analyzed[r.ID] = struct{}{}
	return true
}

// TogglePath marks every request in the group analyzed, unless the whole group
// is already analyzed, in which case it clears them. Returns the new state.
func (s *ReviewSet) TogglePath(g *PathGroup) bool {
	if s.PathAnalyzed(g) {
		for _, r := range g.Requests {
			delete(s.analyzed, r.ID)
		}
		return false
	}
	for _, r := range g.Requests {
		s.analyzed[r.ID] = struct{}{}
	}
	return true
}

// PathProgress returns how many of the group's requests are analyzed and the
// total.
func (s *ReviewSet) PathProgress(g *PathGroup) (done, total int) {
	total = len(g.Requests)
	for _, r := range g.Requests {
		if _, ok := s.analyzed[r.ID]; ok {
			done++
		}
	}
	return done, total
}

// PathAnalyzed reports whether every request in a non-empty group is analyzed.
func (s *ReviewSet) PathAnalyzed(g *PathGroup) bool {
	done, total := s.PathProgress(g)
	return total > 0 && done == total
}

// Count returns the number of analyzed requests.
func (s *ReviewSet) Count() int { return len(s.analyzed) }

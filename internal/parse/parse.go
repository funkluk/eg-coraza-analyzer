// Package parse turns a raw Envoy/Coraza log stream into correlated requests.
//
// The log interleaves three relevant line kinds in non-deterministic order:
//   - Envoy access log: a bare JSON object with "requested_server_name".
//   - Coraza rule trigger: "[ts]...[golang] {json}" with crs.violated_rule.
//   - Coraza interruption: "...{...\"msg\":\"request validation failed\"...}".
//
// All three carry the same request id, which is the correlation key.
package parse

import (
	"bufio"
	"encoding/json"
	"io"
	"regexp"
	"strconv"
	"strings"

	"eg-coraza-analyzer/internal/model"
)

// Rule 980170 (RESPONSE-980-CORRELATION, tag "reporting") logs the anomaly
// scores for every request — even unblocked ones — in its message, e.g.
//
//	"...(Inbound Scores: blocking=5, detection=5, ...) - (Outbound Scores: blocking=0, detection=0, ...)..."
//
// We read the detection score, which can exceed the blocking score depending on
// the Coraza scoring configuration.
var (
	reInboundScore  = regexp.MustCompile(`Inbound Scores:.*?detection=(\d+)`)
	reOutboundScore = regexp.MustCompile(`Outbound Scores:.*?detection=(\d+)`)
)

// parseCorrelationScores extracts the inbound/outbound detection scores from a
// rule 980170 message. ok is false when neither score is present.
func parseCorrelationScores(msg string) (in, out int, ok bool) {
	if m := reInboundScore.FindStringSubmatch(msg); m != nil {
		in, _ = strconv.Atoi(m[1])
		ok = true
	}
	if m := reOutboundScore.FindStringSubmatch(msg); m != nil {
		out, _ = strconv.Atoi(m[1])
		ok = true
	}
	return in, out, ok
}

// rawLine captures the union of fields we read from either line shape. Missing
// fields stay zero; unknown fields are ignored by encoding/json.
type rawLine struct {
	// Access log
	RequestedServerName string `json:"requested_server_name"`
	Method              string `json:"method"`
	ResponseCode        int    `json:"response_code"`
	OriginPath          string `json:"x-envoy-origin-path"`
	XForwardedFor       string `json:"x-forwarded-for"`
	XRequestID          string `json:"x-request-id"`

	// Coraza (both rule triggers and interruptions)
	Msg           string `json:"msg"`
	RequestID     string `json:"request_id"`
	RequestIDDash string `json:"request-id"`
	URI           string `json:"uri"`
	Client        string `json:"client"`
	CRS           *struct {
		ViolatedRule *struct {
			ID       string   `json:"id"`
			Message  string   `json:"message"`
			Data     string   `json:"data"`
			Severity string   `json:"severity"`
			Category string   `json:"category"`
			Tags     []string `json:"tags"`
			Match    struct {
				Name  string `json:"name"`
				Key   string `json:"key"`
				Op    string `json:"op"`
				Value string `json:"value"`
			} `json:"match"`
		} `json:"violated_rule"`
	} `json:"crs"`
}

// extractJSON returns the substring from the first '{' to the last '}', or ""
// if the line contains no brace-delimited object.
func extractJSON(line string) string {
	start := strings.IndexByte(line, '{')
	end := strings.LastIndexByte(line, '}')
	if start < 0 || end <= start {
		return ""
	}
	return line[start : end+1]
}

func paranoiaLevel(tags []string) int {
	const prefix = "paranoia-level/"
	for _, t := range tags {
		if strings.HasPrefix(t, prefix) {
			if n, err := strconv.Atoi(t[len(prefix):]); err == nil {
				return n
			}
		}
	}
	return 0
}

func stripQuery(uri string) string {
	if i := strings.IndexByte(uri, '?'); i >= 0 {
		return uri[:i]
	}
	return uri
}

// Parse reads the log and returns requests correlated by request id. Requests
// are returned in first-seen order.
func Parse(r io.Reader) ([]*model.Request, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	byID := map[string]*model.Request{}
	var order []string
	reported := map[string]bool{} // request ids whose score came from rule 980170

	get := func(id string) *model.Request {
		req, ok := byID[id]
		if !ok {
			req = &model.Request{ID: id}
			byID[id] = req
			order = append(order, id)
		}
		return req
	}

	for sc.Scan() {
		js := extractJSON(sc.Text())
		if js == "" {
			continue
		}
		var rl rawLine
		if err := json.Unmarshal([]byte(js), &rl); err != nil {
			continue
		}

		switch {
		case rl.RequestedServerName != "":
			req := get(rl.XRequestID)
			req.Vhost = rl.RequestedServerName
			req.Method = rl.Method
			req.URI = stripQuery(rl.OriginPath)
			req.ClientIP = rl.XForwardedFor
			req.ResponseCode = rl.ResponseCode
			if rl.ResponseCode == 403 {
				req.Blocked = true
			}

		case rl.CRS != nil && rl.CRS.ViolatedRule != nil:
			vr := rl.CRS.ViolatedRule
			req := get(rl.RequestID)
			// Fallbacks for requests whose access log line is absent; the
			// access-log branch always overrides these with authoritative values.
			if req.URI == "" {
				req.URI = stripQuery(rl.URI)
			}
			if req.ClientIP == "" {
				req.ClientIP = rl.Client
			}
			score, _ := strconv.Atoi(vr.Match.Value)
			switch {
			case vr.ID == "980170":
				// Reporting rule: logged for every request; authoritative source
				// for inbound/outbound scores. Not shown as a violation.
				if in, out, ok := parseCorrelationScores(vr.Message); ok {
					req.InboundScore = in
					req.OutboundScore = out
					reported[rl.RequestID] = true
				}
			case strings.HasPrefix(vr.ID, "949"):
				if !reported[rl.RequestID] { // 980170 (detection) takes precedence
					req.InboundScore = score
				}
			case strings.HasPrefix(vr.ID, "959"):
				if !reported[rl.RequestID] {
					req.OutboundScore = score
				}
			case model.IsSkipRule(vr.ID):
				// 980 (correlation) and any other aggregation rule: skip.
			default:
				req.Violations = append(req.Violations, model.Violation{
					RuleID:   vr.ID,
					Category: vr.Category,
					Message:  vr.Message,
					Severity: vr.Severity,
					Paranoia: paranoiaLevel(vr.Tags),
					Detail:   vr.Data,
					Match: model.Match{
						Name:  vr.Match.Name,
						Key:   vr.Match.Key,
						Value: vr.Match.Value,
					},
				})
			}

		case strings.Contains(rl.Msg, "validation failed"):
			id := rl.RequestID
			if id == "" {
				id = rl.RequestIDDash
			}
			if id != "" {
				get(id).Blocked = true
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}

	requests := make([]*model.Request, 0, len(order))
	for _, id := range order {
		requests = append(requests, byID[id])
	}
	return requests, nil
}

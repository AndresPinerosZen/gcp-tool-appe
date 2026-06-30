package cmd

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/prometheus/prometheus/promql/parser"
)

// pqlMetricSelector matches a PromQL metric name immediately followed by a
// label selector: e.g. kube_job_status_failed{...} or
// job_cronjob:kube_job_status_start_time:max{...}. Used only as a fallback
// when the query can't be parsed by Prometheus' own parser (see
// countMetricReferencesInQuery).
var pqlMetricSelector = regexp.MustCompile(`([a-zA-Z_:][a-zA-Z0-9_:]+)\{`)

// Google Cloud Monitoring alert pricing (effective Sept 1, 2026).
// https://cloud.google.com/products/observability/pricing
const (
	metricReferenceCostUSD    = 0.35
	pointsCostPerMillionUSD   = 0.50
	defaultExecutionPeriodSec = int64(30)
	billingDaysPerMonth       = 30
)

func executionPeriodSeconds(seconds int64) int64 {
	if seconds <= 0 {
		return defaultExecutionPeriodSec
	}
	return seconds
}

func periodsPerMonth(executionPeriodSec int64) float64 {
	return float64(billingDaysPerMonth*24*3600) / float64(executionPeriodSeconds(executionPeriodSec))
}

func monthlyMetricReferenceCost(metricReferences int) float64 {
	if metricReferences <= 0 {
		return 0
	}
	return float64(metricReferences) * metricReferenceCostUSD
}

func monthlyPointsCost(pointsPerExecution int, executionPeriodSec int64) float64 {
	if pointsPerExecution <= 0 {
		return 0
	}
	return float64(pointsPerExecution) * periodsPerMonth(executionPeriodSec) * pointsCostPerMillionUSD / 1_000_000
}

// mqlEveryPattern matches MQL's "| every <duration>" clause, e.g. "| every 1m",
// "| every 30s", "| every 1h". This clause sets the resampling period that
// determines how often the condition is effectively (re-)evaluated.
var mqlEveryPattern = regexp.MustCompile(`(?i)\|\s*every\s+(\d+)\s*([smhd])`)

// mqlEvaluationIntervalSeconds extracts the evaluation interval from an MQL
// query's "| every X" clause. Falls back to defaultExecutionPeriodSec when no
// such clause is present.
func mqlEvaluationIntervalSeconds(query string) int64 {
	m := mqlEveryPattern.FindStringSubmatch(query)
	if m == nil {
		return defaultExecutionPeriodSec
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil || n <= 0 {
		return defaultExecutionPeriodSec
	}
	switch m[2] {
	case "s":
		return n
	case "m":
		return n * 60
	case "h":
		return n * 3600
	case "d":
		return n * 86400
	default:
		return defaultExecutionPeriodSec
	}
}

// promqlBillingSplitOps are the operators Google splits a PromQL condition
// on for billing purposes: its logical operators (and/or/unless) plus its
// threshold/comparison operators (>, <, >=, <=, ==, !=).
// https://cloud.google.com/products/observability/pricing#pricing-alerting
func isPromQLBillingSplitOp(op parser.ItemType) bool {
	switch op {
	case parser.LAND, parser.LOR, parser.LUNLESS,
		parser.GTR, parser.LSS, parser.GTE, parser.LTE, parser.EQLC, parser.NEQ:
		return true
	default:
		return false
	}
}

// billablePromQLSubqueries returns the subqueries of a PromQL expression that
// Google actually bills points for: per Google's billing docs, a PromQL
// condition is "chunked into subqueries by splitting on each logical
// operator (AND, OR, UNLESS) and on each threshold operator (>, <, >=, <=,
// ==, !=)", and points are then summed across every subquery.
//
// We parse the query with Prometheus' own parser and recursively split every
// top-level BinaryExpr that uses one of those operators. Using the real AST
// (rather than scanning the query text by hand) means parentheses, label
// matchers, and string/regex literals containing these operators — e.g.
// `foo{label!="x"}` — are handled correctly for free, since the parser has
// already resolved them into the right tree shape.
//
// Pure scalar leaves (e.g. the "10800" in "... > 10800") are dropped, since a
// bare number returns no time series and so isn't itself billable.
func billablePromQLSubqueries(query string) ([]string, error) {
	expr, err := parser.ParseExpr(query)
	if err != nil {
		return nil, err
	}

	var leaves []parser.Expr
	var walk func(e parser.Expr)
	walk = func(e parser.Expr) {
		if be, ok := e.(*parser.BinaryExpr); ok && isPromQLBillingSplitOp(be.Op) {
			walk(be.LHS)
			walk(be.RHS)
			return
		}
		leaves = append(leaves, e)
	}
	walk(expr)

	out := make([]string, 0, len(leaves))
	for _, e := range leaves {
		if _, ok := e.(*parser.NumberLiteral); ok {
			continue
		}
		out = append(out, e.String())
	}
	return out, nil
}

// countMetricReferencesInQuery counts billable metric references in a query.
//
// Per Google's pricing definitions, "a metric reference is a single mention
// of a metric name within an alerting policy condition" and PromQL/MQL
// conditions "have as many metric references as are used to construct the
// query" — i.e. every textual mention is billed, even if the same metric name
// is referenced multiple times with different label filters (e.g. an
// error-rate ratio that divides one filtered view of a metric by another).
// This was validated against a live alert: a query referencing the same
// PromQL metric name twice (different label filters, for a numerator and a
// denominator) billed 2 metric references ($0.70), not 1.
//   - MQL / threshold filter: each "metric.type" mention is one reference.
//   - PromQL: each metric selector occurrence (a VectorSelector node in the
//     query's AST) is one reference, including repeats of the same metric
//     name. Falls back to a regex-based count if the query can't be parsed.
//
// Falls back to 1 when neither pattern is detected (e.g. a bare fetch expression).
func countMetricReferencesInQuery(query string) int {
	if strings.TrimSpace(query) == "" {
		return 0
	}
	// Cloud Monitoring filter / MQL syntax: metric.type = "..."
	if n := strings.Count(strings.ToLower(query), "metric.type"); n > 0 {
		return n
	}
	if n := countPromQLVectorSelectors(query); n > 0 {
		return n
	}
	return 1
}

// countPromQLVectorSelectors counts every metric selector occurrence in a
// PromQL query by walking its parsed AST. Falls back to a regex-based count
// over the raw text if the query fails to parse.
func countPromQLVectorSelectors(query string) int {
	expr, err := parser.ParseExpr(query)
	if err != nil {
		return len(pqlMetricSelector.FindAllString(query, -1))
	}
	count := 0
	parser.Inspect(expr, func(node parser.Node, _ []parser.Node) error {
		if _, ok := node.(*parser.VectorSelector); ok {
			count++
		}
		return nil
	})
	return count
}

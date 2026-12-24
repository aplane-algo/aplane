// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aplane-algo/aplane/internal/deployment"
	"github.com/aplane-algo/aplane/internal/netlang"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/internal/termsafe"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// ToolErrorCode says why a tool did not do what it was called for. The codes
// are a closed set: these, and for a node that could not be reached or read,
// the NodeStatusCode that node_status gives it.
type ToolErrorCode string

const (
	// ToolInvalidArgument: the arguments are not what the tool takes.
	ToolInvalidArgument ToolErrorCode = "invalid_argument"
	// ToolUnknownNode: no node has the name.
	ToolUnknownNode ToolErrorCode = "unknown_node"
	// ToolWorkspaceRefused: a workspace path, or what is there, is refused.
	ToolWorkspaceRefused ToolErrorCode = "workspace_refused"
	// ToolFileExists: the resolved manifest's name is taken.
	ToolFileExists ToolErrorCode = "file_exists"
	// ToolDeploymentInvalid: the deployment file is refused; Problems lists
	// why.
	ToolDeploymentInvalid ToolErrorCode = "deployment_invalid"
	// ToolNetworkInvalid: the network file is refused; NetworkProblems lists
	// why.
	ToolNetworkInvalid ToolErrorCode = "network_invalid"
	// ToolDeclined: the person was asked to agree to the call and said no.
	ToolDeclined ToolErrorCode = "declined"
	// ToolPolicyInvalid: a policy document is refused; PolicyProblems lists
	// why.
	ToolPolicyInvalid ToolErrorCode = "policy_invalid"
	// ToolChangeTooLarge: the change is more than a node takes.
	ToolChangeTooLarge ToolErrorCode = "change_too_large"
	// ToolChangeNotPending: the change was decided, or is being applied.
	ToolChangeNotPending ToolErrorCode = "change_not_pending"
	// ToolApplyRunning: another apply or write with these credentials runs.
	ToolApplyRunning ToolErrorCode = "apply_running"
	// ToolNotConverged: no resolved manifest was written; Result is the
	// status.
	ToolNotConverged ToolErrorCode = "not_converged"
	// ToolFilesChanged: no resolved manifest was written, since the files
	// changed meanwhile; Result is the status.
	ToolFilesChanged ToolErrorCode = "files_changed"
	// ToolNodeRefused: the node refused the request; NodeCode says why.
	ToolNodeRefused ToolErrorCode = "node_refused"
	// ToolOutcomeUnknown: the node did not answer a write, or failed while it
	// acted, so it may have carried it out.
	ToolOutcomeUnknown ToolErrorCode = "outcome_unknown"
	// ToolAnswerTooLarge: the result is too large to give.
	ToolAnswerTooLarge ToolErrorCode = "answer_too_large"
	// ToolInterrupted: the client went away, or apdeploy was stopped.
	ToolInterrupted ToolErrorCode = "interrupted"
	// ToolLocal: something on apdeploy's own machine is wrong, its credential
	// directory say, for a person to look at.
	ToolLocal ToolErrorCode = "local"
	// ToolInternal: a fault in apdeploy itself ended the call, so what it did
	// before is not known. apdeploy's own log has the fault.
	ToolInternal ToolErrorCode = "internal"
)

// ToolError is the answer of a call that failed. Detail is for a person, and
// node text in it is data.
type ToolError struct {
	Code   ToolErrorCode `json:"code"`
	Detail string        `json:"detail"`
	// NodeCode is the node's own error code, when it answered with one.
	NodeCode        string                 `json:"node_code,omitempty"`
	Problems        []deployment.Problem   `json:"problems,omitempty"`
	NetworkProblems netlang.Problems       `json:"network_problems,omitempty"`
	PolicyProblems  []policyauthor.Problem `json:"policy_problems,omitempty"`
	// Result is what the call did all the same: the files written, the
	// writes sent, or the status that was read.
	Result any `json:"result,omitempty"`
}

// toolFailure is a failure a tool found itself, with its code.
type toolFailure struct {
	code     ToolErrorCode
	text     string
	problems []policyauthor.Problem
}

func (e *toolFailure) Error() string { return e.text }

// ErrInvalidArgument and ErrPolicyInvalid are what a failure with those codes
// is to the command line.
var (
	ErrInvalidArgument = errors.New("invalid argument")
	ErrPolicyInvalid   = errors.New("policy document invalid")
)

func (e *toolFailure) Is(target error) bool {
	return target == ErrInvalidArgument && e.code == ToolInvalidArgument || target == ErrPolicyInvalid && e.code == ToolPolicyInvalid
}

// PolicyProblems are the problems of the policy document err refuses.
func PolicyProblems(err error) []policyauthor.Problem {
	var failure *toolFailure
	if errors.As(err, &failure) {
		return failure.problems
	}
	return nil
}

func invalidArgument(format string, args ...any) error {
	return &toolFailure{code: ToolInvalidArgument, text: fmt.Sprintf(format, args...)}
}

// failed is the answer of a call that ended with err, and with result, unless
// it is nil.
func (t *Toolset) failed(result any, err error) ToolAnswer {
	answer := toolError(err)
	answer.Detail, answer.Result = t.withoutPaths(answer.Detail), result
	data, encodeErr := json.Marshal(answer)
	if encodeErr != nil || len(data) > maxToolAnswer {
		answer.Result = nil
		data, _ = json.Marshal(answer)
	}
	return ToolAnswer{Text: string(termsafe.JSON(data)), Failed: true}
}

// withoutPaths is an error's text without the two directories' places on this
// machine, which are nothing an assistant needs: a path in one becomes
// relative to it, and one beside it is left out.
func (t *Toolset) withoutPaths(text string) string {
	dirs := []struct{ path, name string }{{t.agent.dir, "<credential directory>"}, {t.dir, "<workspace>"}}
	for _, dir := range dirs {
		text = regexp.MustCompile(regexp.QuoteMeta(dir.path)+`[\w.-]*/?`).ReplaceAllStringFunc(text, func(match string) string {
			switch after := strings.TrimPrefix(match, dir.path); {
			case after == "/":
				return ""
			case strings.Trim(after, ".") == "":
				return dir.name + after
			}
			return match
		})
	}
	for _, dir := range dirs {
		if parent := filepath.Dir(dir.path); parent != "/" {
			text = regexp.MustCompile(regexp.QuoteMeta(parent)+`(/[^\s"':]*)?`).ReplaceAllString(text, "<path>")
		}
	}
	return text
}

// toolErrors are the errors that stand for a code whatever they wrap.
var toolErrors = []struct {
	err  error
	code ToolErrorCode
}{
	{context.Canceled, ToolInterrupted},
	{ErrNotConverged, ToolNotConverged},
	{ErrFilesChanged, ToolFilesChanged},
	{ErrChangedSincePlan, ToolFilesChanged},
	{ErrApplyRunning, ToolApplyRunning},
	{ErrUnknownNode, ToolUnknownNode},
	{ErrInvalidChangeID, ToolInvalidArgument},
	{ErrChangeNotPending, ToolChangeNotPending},
	{ErrWorkspace, ToolWorkspaceRefused},
	{fs.ErrExist, ToolFileExists},
}

func toolError(err error) ToolError {
	answer := ToolError{Code: ToolLocal, Detail: err.Error()}
	var failure *toolFailure
	var invalid *deployment.Error
	var network *netlang.Error
	var node *nodeError
	switch {
	case errors.As(err, &failure):
		answer.Code, answer.PolicyProblems = failure.code, failure.problems
		return answer
	case errors.As(err, &invalid):
		answer.Code, answer.Problems = ToolDeploymentInvalid, invalid.Problems
		answer.Detail = "the deployment is refused"
		return answer
	case errors.As(err, &network):
		answer.Code, answer.NetworkProblems = ToolNetworkInvalid, network.Problems
		answer.Detail = "the network file is refused"
		if network.Unread() {
			answer.Detail += "; a statement is one of:\n" + netlang.StatementForms
		}
		return answer
	case errors.As(err, &node):
		answer.Code, answer.NodeCode = node.toolCode()
		return answer
	}
	for _, known := range toolErrors {
		if errors.Is(err, known.err) {
			answer.Code = known.code
			break
		}
	}
	return answer
}

// toolCode classifies e, with the node's own code if it answered.
func (e *nodeError) toolCode() (ToolErrorCode, string) {
	var status *signerclient.HTTPStatusError
	answered := errors.As(e.err, &status)
	if e.write {
		if _, uncertain := refusalOf(e.err); uncertain {
			if answered {
				return ToolOutcomeUnknown, status.Code
			}
			return ToolOutcomeUnknown, ""
		}
	}
	switch {
	case !answered:
		return ToolErrorCode(nodeErrorCode(e.err)), ""
	case status.IsLocked():
		return ToolErrorCode(NodeLocked), status.Code
	case status.Code == signerapi.ErrCodeDeployNotAllowed:
		return ToolErrorCode(NodeDeployNotAllowed), status.Code
	case status.StatusCode >= http.StatusInternalServerError:
		return ToolErrorCode(NodeUnavailable), status.Code
	}
	return ToolNodeRefused, status.Code
}

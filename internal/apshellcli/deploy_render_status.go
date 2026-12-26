// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/aplane-algo/aplane/internal/deployapp"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// rekeyCount is how many rekeys a file asks for on a network, and how many are
// made.
type rekeyCount struct {
	network     string
	asked, made int
}

func (c *rekeyCount) add(op deployapp.Op) {
	c.asked++
	if op.Status == deployapp.StatusMatched && op.Code != deployapp.CodeRecovered {
		c.made++
	}
}

// renderDeployStatus writes where a deployment stands, what each node
// holds of it, and what is left to people. Everything a node or the files
// sent is escaped.
func renderDeployStatus(w io.Writer, status deployapp.Status) {
	counts, recovered := map[deployapp.OpKind]int{}, 0
	var all rekeyCount
	var byNetwork []rekeyCount
	for _, op := range status.Plan.Ops {
		counts[op.Kind]++
		if op.Code == deployapp.CodeRecovered {
			recovered++
		}
		if op.Kind != deployapp.OpRekey {
			continue
		}
		i := slices.IndexFunc(byNetwork, func(c rekeyCount) bool { return c.network == op.Network })
		if i < 0 {
			i, byNetwork = len(byNetwork), append(byNetwork, rekeyCount{network: op.Network})
		}
		all.add(op)
		byNetwork[i].add(op)
	}
	writef(w, "%s    %s    %s    %s    %s    %s open    %d of %s made",
		strings.ToUpper(string(status.State)), count(len(status.Plan.Nodes), "node"), count(counts[deployapp.OpGenerate], "key"),
		count(counts[deployapp.OpReference], "reference"), count(counts[deployapp.OpAsset], "asset"),
		count(status.OpenChanges, "change"), all.made, count(all.asked, "rekey"))
	if recovered > 0 {
		writef(w, ", %d recovered", recovered)
	}
	if len(byNetwork) > 1 {
		var each []string
		for _, c := range byNetwork {
			each = append(each, fmt.Sprintf("%s %d of %d", c.network, c.made, c.asked))
		}
		writef(w, " (%s)", strings.Join(each, ", "))
	}
	writeln(w, "")
	renderNames(w, status.Plan.Names)
	renderNodes(w, status.Plan)
	renderOps(w, status.Plan.Ops)
	renderAdvice(w, status.Plan)
	if len(status.Next) > 0 {
		writeln(w, "\nNext")
		renderNext(w, status.Next)
	}
	renderHandoff(w, status)
	renderHumanSteps(w, status)
}

// renderHandoff writes what each node holds of the deployment, for its
// operator to compare with the node itself.
func renderHandoff(w io.Writer, status deployapp.Status) {
	writeln(w, "\nHandoff, for each node's operator to compare in apadmin")
	for i, handoff := range status.Handoff {
		node := status.Plan.Nodes[i]
		writef(w, "\n%s  %s %s\n", node.Name, node.Endpoint, termsafe.Line(node.URL))
		writef(w, "  host key  %s\n", strings.Join(handoff.HostKeys, ", "))
		writef(w, "  role      %s\n", node.Role)
		writef(w, "  default   sha256 %s\n", field(node.DefaultSHA256))
		for _, key := range handoff.Keys {
			writef(w, "  %s  %s\n", key.Key, termsafe.Line(key.Selector))
			writef(w, "    type      %s\n", keyType(key.KeyType))
			if program := key.ProgramText(); program != "" {
				writef(w, "    program   %s\n", program)
			}
			if key.Cosigner != "" {
				writef(w, "    cosigner  %s, on %s\n", key.CosignerText(), cosignerAt(key.CosignerNodes))
			}
			writef(w, "    policy    %s\n", key.PolicyText())
		}
		if handoff.Note != "" {
			writef(w, "  %s\n", handoff.Note)
		}
	}
}

func cosignerAt(nodes []string) string {
	if len(nodes) == 0 {
		return "no node of the deployment"
	}
	return strings.Join(nodes, " and ")
}

// renderHumanSteps writes what is left to people, numbered in the order to
// do it.
func renderHumanSteps(w io.Writer, status deployapp.Status) {
	if len(status.HumanSteps) == 0 {
		return
	}
	writeln(w, "\nHuman steps, in this order")
	for i, step := range status.HumanSteps {
		writef(w, "%2d  %s\n", i+1, step.Text[0])
		for _, line := range step.Text[1:] {
			writef(w, "    %s\n", line)
		}
	}
	writeln(w, "\n"+strings.Join(status.StepNotes, "\n"))
}

// keyType shows a node's text cut to what a real type takes, so that none can
// be padded to a row that reads as another.
func keyType(name string) string { return termsafe.Field("", name, 64) }

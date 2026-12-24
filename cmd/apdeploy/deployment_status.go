// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"io"
	"strings"

	"github.com/aplane-algo/aplane/internal/apdeployapp"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

func runDeploymentStatus(ctx context.Context, dir, file, writeResolved string, asJSON bool, stdout, stderr io.Writer) int {
	ctx, stop := interruptible(ctx)
	defer stop()
	agent, file, err := openForDeployment(dir, file)
	if err != nil {
		return fail(stderr, err)
	}
	status, err := agent.DeploymentStatus(ctx, apdeployapp.DeploymentStatusRequest{File: file, WriteResolved: writeResolved})
	// A resolved manifest that was not written leaves the status to show.
	if status.State != "" {
		if asJSON {
			writeJSON(stdout, status)
		} else {
			renderDeploymentStatus(stdout, status)
		}
	}
	if err != nil {
		return fail(stderr, err)
	}
	if status.State == apdeployapp.StateBlocked || status.State == apdeployapp.StateConflict {
		return exitFailed
	}
	return exitOK
}

// renderDeploymentStatus writes where a deployment stands, what each node
// holds of it, and what is left to people. Everything a node or the files
// sent is escaped.
func renderDeploymentStatus(w io.Writer, status apdeployapp.DeploymentStatus) {
	counts, rekeyed := map[apdeployapp.OpKind]int{}, 0
	for _, op := range status.Plan.Ops {
		counts[op.Kind]++
		if op.Kind == apdeployapp.OpRekey && op.Status == apdeployapp.StatusMatched {
			rekeyed++
		}
	}
	writef(w, "%s    %s    %s    %s    %s    %s open    %d of %s made\n",
		strings.ToUpper(string(status.State)), count(len(status.Plan.Nodes), "node"), count(counts[apdeployapp.OpGenerate], "key"),
		count(counts[apdeployapp.OpReference], "reference"), count(counts[apdeployapp.OpAsset], "asset"),
		count(status.OpenChanges, "change"), rekeyed, count(counts[apdeployapp.OpRekey], "rekey"))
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
	if status.Resolved != nil {
		writef(w, "\nResolved manifest %s\n", termsafe.Line(status.Resolved.Path))
		writef(w, "  sha256 %s\n", status.Resolved.SHA256)
		writeln(w, "Keep it, and the files it was made from:")
		for _, file := range status.Resolved.Files {
			writef(w, "  %s  %s\n", file.SHA256, termsafe.Line(file.Path))
		}
	}
}

// renderHandoff writes what each node holds of the deployment, for its
// operator to compare with the node itself.
func renderHandoff(w io.Writer, status apdeployapp.DeploymentStatus) {
	writeln(w, "\nHandoff, for each node's operator to compare in apadmin")
	for i, handoff := range status.Handoff {
		node := status.Plan.Nodes[i]
		writef(w, "\n%s  %s %s\n", node.Name, node.Endpoint, termsafe.Line(node.URL))
		writef(w, "  host key  %s\n", strings.Join(handoff.HostKeys, ", "))
		writef(w, "  role      %s, agent changes %s\n", node.Role, field(node.AgentChanges))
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
func renderHumanSteps(w io.Writer, status apdeployapp.DeploymentStatus) {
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

package model

import (
	"errors"
	"regexp"
	"strings"
	"time"
)

// Kubernetes contains only the connector's allowlisted metadata, never manifests.
type Kubernetes struct {
	Cluster         string                `json:"cluster"`
	Namespace       string                `json:"namespace"`
	Kind            string                `json:"kind"`
	Name            string                `json:"name"`
	UID             string                `json:"uid"`
	ResourceVersion string                `json:"resource_version"`
	Owner           *KubernetesOwner      `json:"owner,omitempty"`
	Node            string                `json:"node,omitempty"`
	Phase           string                `json:"phase,omitempty"`
	Reason          string                `json:"reason,omitempty"`
	Containers      []KubernetesContainer `json:"containers,omitempty"`
	Report          *KubernetesReport     `json:"report,omitempty"`
	ObservedAt      time.Time             `json:"observed_at"`
	Fresh           bool                  `json:"fresh"`
}

type KubernetesOwner struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	UID  string `json:"uid"`
}

type KubernetesContainer struct {
	Name        string `json:"name"`
	RuntimeID   string `json:"runtime_id,omitempty"`
	ImageDigest string `json:"image_digest,omitempty"`
	Ready       bool   `json:"ready"`
	Restarts    int64  `json:"restarts"`
}

type KubernetesReport struct {
	Scanner     string    `json:"scanner"`
	Version     string    `json:"version"`
	Container   string    `json:"container,omitempty"`
	ImageDigest string    `json:"image_digest,omitempty"`
	UpdatedAt   time.Time `json:"updated_at"`
	ImportedAt  time.Time `json:"imported_at"`
	State       string    `json:"state"`
}

var kubeID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:-]*$`)
var digestID = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

func KubernetesID(s string, max int) bool { return len(s) <= max && kubeID.MatchString(s) }
func ImageDigest(s string) string {
	if i := strings.LastIndex(s, "sha256:"); i >= 0 && digestID.MatchString(s[i:]) {
		return s[i:]
	}
	return ""
}

func (k *Kubernetes) Artifact() string {
	return "k8s://" + k.Cluster + "/" + k.Namespace + "/" + k.Kind + "/" + k.UID
}

func (k *Kubernetes) Validate(now time.Time) error {
	bad := errors.New("invalid Kubernetes metadata")
	if !KubernetesID(k.Cluster, 128) || (k.Namespace != "_cluster" && !KubernetesID(k.Namespace, 63)) || !KubernetesID(k.Kind, 64) || !KubernetesID(k.Name, 253) || !KubernetesID(k.UID, 128) || !KubernetesID(k.ResourceVersion, 128) || len(k.Artifact()) > 512 || k.ObservedAt.IsZero() || k.ObservedAt.After(now.Add(5*time.Minute)) || len(k.Containers) > 128 {
		return bad
	}
	for _, s := range []string{k.Node, k.Phase, k.Reason} {
		if s != "" && !KubernetesID(s, 253) {
			return bad
		}
	}
	if o := k.Owner; o != nil && (!KubernetesID(o.Kind, 64) || !KubernetesID(o.Name, 253) || !KubernetesID(o.UID, 128)) {
		return bad
	}
	for _, c := range k.Containers {
		if !KubernetesID(c.Name, 63) || len(c.RuntimeID) > 160 || strings.ContainsAny(c.RuntimeID, "\n\r\x00") || c.ImageDigest != "" && !digestID.MatchString(c.ImageDigest) || c.Restarts < 0 {
			return bad
		}
	}
	if r := k.Report; r != nil {
		if !KubernetesID(r.Scanner, 128) || !KubernetesID(r.Version, 64) || r.Container != "" && !KubernetesID(r.Container, 63) || r.ImageDigest != "" && !digestID.MatchString(r.ImageDigest) || r.ImportedAt.IsZero() || r.ImportedAt.After(now.Add(5*time.Minute)) || r.UpdatedAt.After(now.Add(5*time.Minute)) {
			return bad
		}
		switch r.State {
		case "current", "stale", "missing-digest", "unmatched", "unknown-time":
		default:
			return bad
		}
	}
	return nil
}

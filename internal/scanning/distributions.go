package scanning

// comparison is how a distribution's releases are told apart.
type comparison int

const (
	byMajor comparison = iota
	byMajorMinor
	rolling
)

type distribution struct {
	packageType string
	database    string // the name the Grype database knows it by
	compare     comparison
}

// distributions is the support table, keyed by the distribution's ID. It is
// complete: no other distribution is supported.
//
// @spec SCAN-OSS-001, SCAN-OSS-002, SCAN-OSS-003, RESULT-SUPP-009
var distributions = map[string]distribution{
	"alpine":     {"apk", "alpine", byMajorMinor},
	"azurelinux": {"rpm", "azurelinux", byMajorMinor},
	"mariner":    {"rpm", "mariner", byMajorMinor},
	"photon":     {"rpm", "photon", byMajorMinor},
	"ubuntu":     {"deb", "ubuntu", byMajorMinor},
	"sles":       {"rpm", "sles", byMajorMinor},

	"debian":     {"deb", "debian", byMajor},
	"fedora":     {"rpm", "fedora", byMajor},
	"amzn":       {"rpm", "amazonlinux", byMajor},
	"ol":         {"rpm", "oraclelinux", byMajor},
	"rhel":       {"rpm", "redhat", byMajor},
	"centos":     {"rpm", "redhat", byMajor},
	"rocky":      {"rpm", "redhat", byMajor},
	"almalinux":  {"rpm", "redhat", byMajor},
	"scientific": {"rpm", "redhat", byMajor},

	"wolfi":      {"apk", "wolfi", rolling},
	"chainguard": {"apk", "chainguard", rolling},
	"arch":       {"alpm", "archlinux", rolling},
}

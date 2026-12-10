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
	grype       string // the name Grype's output gives it
	compare     comparison
}

// distributions is the support table, keyed by the distribution's ID. It is
// complete: no other distribution is supported.
//
// @spec SCAN-OSS-001, SCAN-OSS-002, SCAN-OSS-003, RESULT-SUPP-009
var distributions = map[string]distribution{
	"alpine":     {"apk", "alpine", "alpine", byMajorMinor},
	"azurelinux": {"rpm", "azurelinux", "azurelinux", byMajorMinor},
	"mariner":    {"rpm", "mariner", "mariner", byMajorMinor},
	"photon":     {"rpm", "photon", "photon", byMajorMinor},
	"ubuntu":     {"deb", "ubuntu", "ubuntu", byMajorMinor},
	"sles":       {"rpm", "sles", "sles", byMajorMinor},

	"debian":     {"deb", "debian", "debian", byMajor},
	"fedora":     {"rpm", "fedora", "fedora", byMajor},
	"amzn":       {"rpm", "amazonlinux", "amazonlinux", byMajor},
	"ol":         {"rpm", "oraclelinux", "oraclelinux", byMajor},
	"rhel":       {"rpm", "redhat", "redhat", byMajor},
	"centos":     {"rpm", "redhat", "centos", byMajor},
	"rocky":      {"rpm", "redhat", "rockylinux", byMajor},
	"almalinux":  {"rpm", "redhat", "almalinux", byMajor},
	"scientific": {"rpm", "redhat", "scientific", byMajor},

	"wolfi":      {"apk", "wolfi", "wolfi", rolling},
	"chainguard": {"apk", "chainguard", "chainguard", rolling},
	"arch":       {"alpm", "archlinux", "archlinux", rolling},
}

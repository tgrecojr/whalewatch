package logging

// Codes returns every error and reason code the package writes, for the test
// that each is named in a design.
func Codes() []string {
	var all []string
	for _, c := range errorCodes {
		all = append(all, string(c))
	}
	for _, c := range reasonCodes {
		all = append(all, string(c))
	}
	return all
}

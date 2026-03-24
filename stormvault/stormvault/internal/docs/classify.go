package docs

import (
	"bufio"
	"os"
	"strings"
)

type Classifier struct {
	patterns map[string][]string
}

type ClassifyResult struct {
	SuggestedLevel string   `json:"suggested_level"`
	Markers        []string `json:"markers_found"`
	Confidence     float64  `json:"confidence"`
}

func NewClassifier() *Classifier {
	return &Classifier{
		patterns: map[string][]string{
			"TS_SCI": {
				"NOFORN", "SI-GAMMA", "HCS-O", "TALENT KEYHOLE",
				"COMINT", "SIGINT DERIVED", "TK//",
			},
			"TOP_SECRET": {
				"TOP SECRET", "TS//", "COSMIC TOP SECRET",
				"ATOMAL", "BOHEMIA",
			},
			"SECRET": {
				"SECRET//", "NATO SECRET", "LIMDIS",
				"RELEASABLE TO", "REL TO",
			},
			"CONFIDENTIAL": {
				"CONFIDENTIAL//", "NATO CONFIDENTIAL",
				"RESTRICTED DATA",
			},
		},
	}
}

func (c *Classifier) AnalyzeFile(path string) (*ClassifyResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	highest := "UNCLASSIFIED"
	var markers []string
	levelScore := map[string]int{
		"UNCLASSIFIED": 0,
		"CONFIDENTIAL": 1,
		"SECRET":       2,
		"TOP_SECRET":   3,
		"TS_SCI":       4,
	}

	scanner := bufio.NewScanner(f)
	lineCount := 0
	matchCount := 0

	for scanner.Scan() {
		line := strings.ToUpper(scanner.Text())
		lineCount++

		for level, pats := range c.patterns {
			for _, pat := range pats {
				if strings.Contains(line, pat) {
					matchCount++
					markers = append(markers, pat)
					if levelScore[level] > levelScore[highest] {
						highest = level
					}
				}
			}
		}
	}

	confidence := 0.0
	if lineCount > 0 && matchCount > 0 {
		confidence = float64(matchCount) / float64(lineCount)
		if confidence > 1.0 {
			confidence = 1.0
		}
	}

	return &ClassifyResult{
		SuggestedLevel: highest,
		Markers:        markers,
		Confidence:     confidence,
	}, nil
}

func (c *Classifier) QuickCheck(content string) string {
	upper := strings.ToUpper(content)
	for _, level := range []string{"TS_SCI", "TOP_SECRET", "SECRET", "CONFIDENTIAL"} {
		for _, pat := range c.patterns[level] {
			if strings.Contains(upper, pat) {
				return level
			}
		}
	}
	return "UNCLASSIFIED"
}

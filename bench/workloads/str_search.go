package main

import (
	"fmt"
	"strings"
)

func main() {
	var b strings.Builder
	for i := 0; i < 20000; i++ {
		b.WriteString("abcdefgh")
	}
	s := b.String()
	hits := 0
	for j := 0; j < 10000; j++ {
		if strings.Contains(s, "ghz") {
			hits++
		}
	}
	fmt.Println(len(s) + hits)
}

// file: tools/get_time.go
package main

import (
	"fmt"
	"time"
)

func main() {
	utcTime := time.Now().UTC().Format("02-01-2006 15:04:05")
	fmt.Print(utcTime + " UTC")
}

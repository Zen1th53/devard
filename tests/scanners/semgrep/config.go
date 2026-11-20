package config

import "crypto/tls"

// ruleid: appsec.go.insecure-tls
var config = tls.Config{InsecureSkipVerify: true}

package main

import (
	"crypto/tls"
	"database/sql"
	"fmt"
	"net/http"
	"os/exec"
)

const apiToken = "hardcoded-service-token-fixture"

func handleOrder(db *sql.DB, id string) {
	query := fmt.Sprintf("SELECT * FROM orders WHERE id = '%s'", id)
	_, _ = db.Query(query)
}

func runTool(arg string) {
	_ = exec.Command("sh", "-c", arg).Run()
}

func insecureClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
}

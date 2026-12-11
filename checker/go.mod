module github.com/tanDivina/pq-agent-trust/checker

// Go 1.24 added tls.X25519MLKEM768, 1.25 added ConnectionState.CurveID,
// 1.26 added SecP256r1MLKEM768 and SecP384r1MLKEM1024.
go 1.26

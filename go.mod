module github.com/PQAuth/pqauth-resource-svr

go 1.25.1

require (
	github.com/PQAuth/pqauth-core v0.0.0-20260307135431-e8ac0fc6a59d
	github.com/PQAuth/pqauth-svr-core v0.0.0-20260307135737-d619facf1c66
)

replace (
	github.com/PQAuth/pqauth-core => ../pqauth-core
	github.com/PQAuth/pqauth-svr-core => ../pqauth-svr-core
)

require (
	github.com/andybalholm/brotli v1.1.0 // indirect
	github.com/cloudflare/circl v1.6.2 // indirect
	github.com/gofiber/fiber/v2 v2.52.12 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/kasperdi/SPHINCSPLUS-golang v0.0.0-20231223193046-84468b93f7e9 // indirect
	github.com/klauspost/compress v1.17.9 // indirect
	github.com/mattn/go-colorable v0.1.13 // indirect
	github.com/mattn/go-isatty v0.0.20 // indirect
	github.com/mattn/go-runewidth v0.0.16 // indirect
	github.com/rivo/uniseg v0.2.0 // indirect
	github.com/valyala/bytebufferpool v1.0.0 // indirect
	github.com/valyala/fasthttp v1.51.0 // indirect
	github.com/valyala/tcplisten v1.0.0 // indirect
	github.com/zhenfeizhang/falcon-go v0.0.0-20250221155903-e39900011660 // indirect
	golang.org/x/crypto v0.46.0 // indirect
	golang.org/x/sys v0.39.0 // indirect
)

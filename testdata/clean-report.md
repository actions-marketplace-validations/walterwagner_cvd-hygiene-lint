# Sample Clean CVD Report

- **Target:** `example/service` @ `v1.4.2`
- **CVSS v3.1:** **7.5 (High)** (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H`)
- **Synthetic Credential Fixture:** `AKIAEXAMPLEKEY000001`

## Reproduction

```bash
git clone https://example.com/org/service.git
cd service
go test ./...
```

## Expected vs. Observed

- **Expected:** Invalid request payload returns HTTP 400.
- **Observed:** Unbounded allocation terminates the worker process.

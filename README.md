# TrustComponent SDK for Go

The official SDK for the TrustComponent API: TrustCaptcha, TrustAnalytics, TrustMonitoring, Trust VAT Checker and the
platform API, in one package. Developed and hosted in the EU.

Requires Go 1.22 or newer, no dependencies outside the standard library.

## Install

```sh
go get github.com/trustcomponent/trustcomponent-go
```

## Check a TrustCaptcha result

The widget writes a verification token into your form. One call turns it into the result:

```go
import trustcomponent "github.com/trustcomponent/trustcomponent-go"

tc := trustcomponent.New("ak_…")
result, err := tc.Captcha.GetVerificationResult(ctx, r.FormValue("tc-verification-token"))
if err == nil && result.IsVerificationPassed { /* … */ }
```

Create the API key (`ak_…`) in the dashboard under the project's API keys, or under the agency's API keys to reach its client projects. The key decides which projects and modules the client can use.

## Every module

The client is `module → resource → operation`, with the same names in every language:

```go
import "github.com/trustcomponent/trustcomponent-go/api"

projects, _, _ := tc.Platform.Projects.GetProjects(ctx).Execute()
projectID := projects.Content[0].Id
tc.Analytics.Websites.GetWebsites(ctx, projectID).Execute()
tc.TaxValidation.Validations.CreateValidation(ctx, projectID).TaxValidationValidationCreateParams(*api.NewTaxValidationValidationCreateParams("DE", "DE811569869")).Execute()
tc.Monitoring.Monitors.PingHeartbeat(ctx, monitorID).Execute()
tc.Platform.Events.GetEventsOfProject(ctx, projectID).Execute()
```

The full reference of every operation is at https://docs.trustcomponent.com/api/overview/. Guides per module:
[TrustCaptcha](https://docs.trustcomponent.com/captcha/server/overview/), [TrustAnalytics](https://docs.trustcomponent.com/api/analytics/),
[TrustMonitoring](https://docs.trustcomponent.com/api/monitoring/), [Trust VAT Checker](https://docs.trustcomponent.com/api/tax-validation/) (`taxValidation` in the client),
[platform](https://docs.trustcomponent.com/api/platform/). Changes of every release: https://docs.trustcomponent.com/api/release-notes/.

## Configuration

```go
tc := trustcomponent.New("ak_…", trustcomponent.WithTimeout(5*time.Second), trustcomponent.WithMaxRetries(1), trustcomponent.WithIntegration("my-plugin/1.0"))
```

Options: `WithHost`, `WithTimeout`, `WithProxy`, `WithMaxRetries`, `WithDeprecationWarnings`, `WithIntegration`, `WithLogger`, `WithTransport`.

The SDK retries only what the API reserves for retries: `429` with `Retry-After`, `502`, `503`, `504` and a lost
connection (2 retries by default). When the API marks an operation as deprecated, it logs one warning per operation.

Every write (`POST`, `PUT`, `PATCH`, `DELETE`) carries an `Idempotency-Key`, a new one per call and the same one on each of
its retries. The VAT Checker answers a retried write with the stored first answer (`Idempotent-Replayed: true`), so a retry
after a lost answer never creates or deletes twice; a server event batch is deduplicated by the id of each event, and a
repeated heartbeat ping does no harm. Pass your own key to make a call idempotent beyond one process, e.g. with your order number:
`CreateValidation(trustcomponent.WithIdempotencyKey(ctx, "order-4711"), projectID).TaxValidationValidationCreateParams(params).Execute()`.
Every request names the SDK in `User-Agent` and `TrustComponent-Sdk`, together with the integration you set.

## Errors

Every error answer of the API is a `*trustcomponent.Error` carrying the HTTP status and the stable `code` of the API:
`IsInvalidRequest`, `IsAuthentication`, `IsPermission`, `IsPaymentRequired`, `IsLocked`, `IsNotFound`, `IsConflict`, `IsGone`, `IsRateLimit`, `IsServer`, `IsOperationRetired`; an invalid widget token is `trustcomponent.ErrVerificationTokenInvalid`.
A `*trustcomponent.ConnectionError` means no usable answer arrived (timeout, DNS, connection refused, TLS failure, or an answer that is not one of the API, e.g. the page of a proxy); the original error is its `Cause` (`errors.Unwrap`).

```go
result, err := tc.Captcha.GetVerificationResult(ctx, token)
var connErr *trustcomponent.ConnectionError
var apiErr *trustcomponent.Error
switch {
case err == nil:
    // evaluate the result
case errors.As(err, &connErr), errors.As(err, &apiErr) && apiErr.IsServer():
    // TrustCaptcha unreachable: apply your failover decision
default:
    // not verified: reject
}
```

`OperationRetired` means the operation was switched off after its sunset: update the SDK.

## Support

The GitHub repository of this SDK is a read-only mirror of the released source, so pull requests and
issues are not processed there. For questions and bug reports, write to mail@trustcomponent.com or contact support
through https://www.trustcomponent.com.

## License

MIT

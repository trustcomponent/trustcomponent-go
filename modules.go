package trustcomponent

import "github.com/trustcomponent/trustcomponent-go/api"

// CaptchaModule groups the resources of Captcha.
type CaptchaModule struct {
	Verifications *api.CaptchaVerificationsAPIService
}

func newCaptchaModule(client *api.APIClient) *CaptchaModule {
	return &CaptchaModule{
		Verifications: client.CaptchaVerificationsAPI,
	}
}

// AnalyticsModule groups the resources of Analytics.
type AnalyticsModule struct {
	ServerEvents *api.AnalyticsServerEventsAPIService
	Websites     *api.AnalyticsWebsitesAPIService
}

func newAnalyticsModule(client *api.APIClient) *AnalyticsModule {
	return &AnalyticsModule{
		ServerEvents: client.AnalyticsServerEventsAPI,
		Websites:     client.AnalyticsWebsitesAPI,
	}
}

// MonitoringModule groups the resources of Monitoring.
type MonitoringModule struct {
	Monitors *api.MonitoringMonitorsAPIService
}

func newMonitoringModule(client *api.APIClient) *MonitoringModule {
	return &MonitoringModule{
		Monitors: client.MonitoringMonitorsAPI,
	}
}

// TaxValidationModule groups the resources of TaxValidation.
type TaxValidationModule struct {
	Validations       *api.TaxValidationValidationsAPIService
	Schedules         *api.TaxValidationSchedulesAPIService
	ValidationResults *api.TaxValidationValidationResultsAPIService
}

func newTaxValidationModule(client *api.APIClient) *TaxValidationModule {
	return &TaxValidationModule{
		Validations:       client.TaxValidationValidationsAPI,
		Schedules:         client.TaxValidationSchedulesAPI,
		ValidationResults: client.TaxValidationValidationResultsAPI,
	}
}

// PlatformModule groups the resources of Platform.
type PlatformModule struct {
	Projects *api.PlatformProjectsAPIService
	Events   *api.PlatformEventsAPIService
}

func newPlatformModule(client *api.APIClient) *PlatformModule {
	return &PlatformModule{
		Projects: client.PlatformProjectsAPI,
		Events:   client.PlatformEventsAPI,
	}
}

// Version is the SDK version, also sent in the User-Agent.
const Version = "0.0.1-beta.6"

const apiVersion = "0.0.1-beta.6"

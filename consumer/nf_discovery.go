// Copyright 2019 free5GC.org
// SPDX-FileCopyrightText: 2024 Canonical Ltd.
// SPDX-License-Identifier: Apache-2.0
//

package consumer

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/5GC-DEV/openapi-cdac/Nnrf_NFDiscovery"
	"github.com/5GC-DEV/openapi-cdac/models"
	nrfCache "github.com/5GC-DEV/openapi-cdac/nrfcache"
	"github.com/antihax/optional"
	udmContext "github.com/omec-project/udm/context"
	"github.com/omec-project/udm/logger"
	"github.com/omec-project/udm/util"
)

const (
	NFDiscoveryToUDRParamNone int = iota
	NFDiscoveryToUDRParamSupi
	NFDiscoveryToUDRParamExtGroupId
	NFDiscoveryToUDRParamGpsi
)

var (
	CreateSubscription        = SendCreateSubscription
	NRFCacheSearchNFInstances = nrfCache.SearchNFInstances
	StoreApiSearchNFInstances = (*Nnrf_NFDiscovery.NFInstancesStoreApiService).SearchNFInstances
)

var SendSearchNFInstances = func(nrfUri string, targetNfType, requestNfType models.NfType, param *Nnrf_NFDiscovery.SearchNFInstancesParamOpts) (
	models.SearchResult, error,
) {
	if udmContext.UDM_Self().EnableNrfCaching {
		return NRFCacheSearchNFInstances(nrfUri, targetNfType, requestNfType, param)
	} else {
		return SendNfDiscoveryToNrf(nrfUri, targetNfType, requestNfType, param)
	}
}

var SendNfDiscoveryToNrf = func(nrfUri string, targetNfType, requesterNfType models.NfType, param *Nnrf_NFDiscovery.SearchNFInstancesParamOpts,
) (models.SearchResult, error) {
	// Set client and set url
	configuration := Nnrf_NFDiscovery.NewConfiguration()
	configuration.SetBasePath(nrfUri)
	client := Nnrf_NFDiscovery.NewAPIClient(configuration)
	result, res, err := StoreApiSearchNFInstances(client.NFInstancesStoreApi, context.TODO(), targetNfType, requesterNfType, param)
	if res != nil && res.StatusCode == http.StatusTemporaryRedirect {
		err = fmt.Errorf("temporary redirect for non NRF consumer")
	}
	if res != nil && res.Body != nil {
		logger.ConsumerLog.Infof("Received response from NRF for SearchNFInstances, status: %d for Supi: %s", res.StatusCode, param.Supi)
		defer func() {
			if bodyCloseErr := res.Body.Close(); bodyCloseErr != nil {
				err = fmt.Errorf("SearchNFInstances' response body cannot close: %w", bodyCloseErr)
			}
		}()
	} else {
		logger.ConsumerLog.Error("Response nil from NRF for SearchNFInstances")
	}

	udmSelf := udmContext.UDM_Self()
	var nrfSubData models.NrfSubscriptionData
	var problemDetails *models.ProblemDetails
	for _, nfProfile := range result.NfInstances {
		// checking whether the UDM subscribed to this target nfinstanceid or not
		if _, ok := udmSelf.NfStatusSubscriptions.Load(nfProfile.NfInstanceId); !ok {
			nrfSubscriptionData := models.NrfSubscriptionData{
				NfStatusNotificationUri: fmt.Sprintf("%s/nudm-callback/v1/nf-status-notify", udmSelf.GetIPv4Uri()),
				SubscrCond:              &models.NfInstanceIdCond{NfInstanceId: nfProfile.NfInstanceId},
				ReqNfType:               requesterNfType,
			}
			nrfSubData, problemDetails, err = CreateSubscription(nrfUri, nrfSubscriptionData)
			if problemDetails != nil {
				logger.ConsumerLog.Errorf("SendCreateSubscription to NRF, Problem[%+v]", problemDetails)
			} else if err != nil {
				logger.ConsumerLog.Errorf("SendCreateSubscription Error[%+v]", err)
			}
			udmSelf.NfStatusSubscriptions.Store(nfProfile.NfInstanceId, nrfSubData.SubscriptionId)
		}
	}

	return result, err
}

func SendNFInstancesUDR(id string, types int) string {
	startTime := time.Now()
	logger.ConsumerLog.Infof("Sending NRF discovery for SUPI=%s", id)
	logger.ConsumerLog.Infof("[TIMING] SendNFInstancesUDR START supi=%s", id)
	self := udmContext.UDM_Self()
	targetNfType := models.NfType_UDR
	requestNfType := models.NfType_UDM
	localVarOptionals := &Nnrf_NFDiscovery.SearchNFInstancesParamOpts{
		Supi: optional.NewString(id),
		// 	DataSet: optional.NewInterface(models.DataSetId_SUBSCRIPTION),
	}
	// switch types {
	// case NFDiscoveryToUDRParamSupi:
	// 	localVarOptionals.Supi = optional.NewString(id)
	// case NFDiscoveryToUDRParamExtGroupId:
	// 	localVarOptionals.ExternalGroupIdentity = optional.NewString(id)
	// case NFDiscoveryToUDRParamGpsi:
	// 	localVarOptionals.Gpsi = optional.NewString(id)
	// }
	logger.ConsumerLog.Infof("[TIMING] SendSearchNFInstances START supi=%s", id)
	searchStart := time.Now()
	result, err := SendSearchNFInstances(self.NrfUri, targetNfType, requestNfType, localVarOptionals)
	logger.ConsumerLog.Infof("[TIMING] SendSearchNFInstances END supi=%s took=%s err=%v instances=%d",
		id, time.Since(searchStart), err, len(result.NfInstances))
	if err != nil {
		logger.Handlelog.Error(err.Error())
		logger.ConsumerLog.Infof("[TIMING] SendNFInstancesUDR END supi=%s total=%s result=error",
			id, time.Since(startTime))
		return ""
	}
	for _, profile := range result.NfInstances {
		return util.SearchNFServiceUri(profile, models.ServiceName_NUDR_DR, models.NfServiceStatus_REGISTERED)
	}
	logger.ConsumerLog.Infof("[TIMING] SendNFInstancesUDR END supi=%s total=%s result=empty",
		id, time.Since(startTime))
	return ""
}

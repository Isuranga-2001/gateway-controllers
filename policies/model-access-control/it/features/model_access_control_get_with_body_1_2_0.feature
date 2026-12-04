# Copyright (c) 2026, Choreo Labs LLC. (https://choreolabs.com).
#
# Choreo Labs licenses this file to you under the Apache License,
# Version 2.0 (the "License"); you may not use this file except
# in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

@model-access-control
Feature: Model access control on a GET with a body (gateway 1.2.0)
  As an API developer
  I want a request that carries a body on a GET to be handled the way the gateway delivers it
  So that a denied model is never forwarded unchecked

  Gateway 1.2.0 treats a GET as bodyless and hands the policy no body although the request declares one. The policy cannot check what the provider would read, so it rejects the request.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"
    And I generate a unique resource name from "mac-get-provider" and store it as "providerName"
    And I generate a unique value from "mac-get-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "mac-get-provider" and store it as "providerVersion"
    And I generate a unique API context from "/mac-get-provider" and store it as "providerContext"

  Scenario: A GET that carries a body
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}                  |
      | name                | ${CTX:providerName}                        |
      | displayName         | ${CTX:providerDisplayName}                 |
      | version             | ${CTX:providerVersion}                     |
      | template            | openai                                     |
      | spec.context        | ${CTX:providerContext}                     |
      | spec.upstream.url   | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode  | allow_all                                  |
      | spec.globalPolicies | [{"name":"model-access-control","version":"v0","params":{"models":["gpt-4o"]}}] |
    Then the response status code should be 201
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 200 with body:
      """
      {"model":"gpt-4o","messages":[]}
      """
    When I send a "GET" request to "${CTX:providerContext}/models" with body:
      """
      {"model":"gpt-4"}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"
    # Nothing reached the provider.
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/models"
    Then the response status code should be 204
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

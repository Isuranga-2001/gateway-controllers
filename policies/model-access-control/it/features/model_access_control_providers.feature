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
Feature: Model access control on Gemini, Anthropic and Azure providers
  As an API developer
  I want the policy to read the model where each provider's template says
  So that one policy works for native calls and after any transformer

  The capture service answers with the request it received, which is not a provider reply, so a
  transformed call is checked through what the capture service recorded. A router can send one proxy's
  calls to providers whose templates put the model in different places.

  The Azure scenarios follow the model access control document: an Azure deployment path is checked
  only when the azure-openai and azureai-foundry templates map /openai/deployments/* to the
  deployment in the path, so a template without that mapping shows up as a failure marked @known-issue.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"
    And I generate a unique resource name from "mac-pv-provider" and store it as "providerName"
    And I generate a unique value from "mac-pv-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "mac-pv-provider" and store it as "providerVersion"
    And I generate a unique API context from "/mac-pv-provider" and store it as "providerContext"
    And I generate a unique resource name from "mac-pv-proxy-a" and store it as "proxyAName"
    And I generate a unique value from "mac-pv-proxy-a" and store it as "proxyADisplayName"
    And I generate a unique API version from "mac-pv-proxy-a" and store it as "proxyAVersion"
    And I generate a unique API context from "/mac-pv-proxy-a" and store it as "proxyAContext"
    And I generate a unique resource name from "mac-pv-proxy-b" and store it as "proxyBName"
    And I generate a unique value from "mac-pv-proxy-b" and store it as "proxyBDisplayName"
    And I generate a unique API version from "mac-pv-proxy-b" and store it as "proxyBVersion"
    And I generate a unique API context from "/mac-pv-proxy-b" and store it as "proxyBContext"

  Scenario: Gemini reads the whole model name from the path, natively and after the transformer
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}                  |
      | name                | ${CTX:providerName}                        |
      | displayName         | ${CTX:providerDisplayName}                 |
      | version             | ${CTX:providerVersion}                     |
      | template            | gemini                                     |
      | spec.context        | ${CTX:providerContext}                     |
      | spec.upstream.url   | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode  | allow_all                                  |
      | spec.globalPolicies | [{"name":"model-access-control","version":"v0","params":{"models":["gemini-2.5-flash"],"fallback":{"model":"gemini-2.5-flash"}}}] |
    Then the response status code should be 201
    # Proxy A: the transformer, then the policy. Proxy B: the wrong order.
    When I create LLM proxy from "resources/templates/llm-proxy.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion} |
      | name                | ${CTX:proxyAName}         |
      | displayName         | ${CTX:proxyADisplayName}  |
      | version             | ${CTX:proxyAVersion}      |
      | context             | ${CTX:proxyAContext}      |
      | provider.id         | ${CTX:providerName}       |
      | spec.globalPolicies | [{"name":"openai-to-gemini-transformer","version":"v0","params":{}},{"name":"model-access-control","version":"v0","params":{"models":["gemini-2.5-flash","gemini-2.5-pro"]}}] |
    Then the response status code should be 201
    When I create LLM proxy from "resources/templates/llm-proxy.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion} |
      | name                | ${CTX:proxyBName}         |
      | displayName         | ${CTX:proxyBDisplayName}  |
      | version             | ${CTX:proxyBVersion}      |
      | context             | ${CTX:proxyBContext}      |
      | provider.id         | ${CTX:providerName}       |
      | spec.globalPolicies | [{"name":"model-access-control","version":"v0","params":{"models":["gemini-2.5-flash"]}},{"name":"openai-to-gemini-transformer","version":"v0","params":{}}] |
    Then the response status code should be 201

    # Native, listed: forwarded unchanged.
    When I send a "POST" request to "${CTX:providerContext}/v1beta/models/gemini-2.5-flash:generateContent" until status 200 with body:
      """
      {"contents":[{"parts":[{"text":"native-listed"}]}]}
      """
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/v1beta/models/gemini-2.5-flash:generateContent"
    Then the JSON response field "body" should contain "native-listed"
    # Native, denied: the path gets the fallback model, and the method suffix is kept.
    When I send a "POST" request to "${CTX:providerContext}/v1beta/models/gemini-2.5-pro:streamGenerateContent" with body:
      """
      {"contents":[{"parts":[{"text":"native-denied"}]}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/v1beta/models/gemini-2.5-flash:streamGenerateContent"
    Then the JSON response field "body" should contain "native-denied"
    # A listed name with more after it is not the whole name: rejected.
    When I send a "POST" request to "${CTX:providerContext}/v1beta/models/gemini-2.5-flash_x:generateContent" with body:
      """
      {"contents":[]}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"

    # Proxy A: a model outside its list is denied before the provider; a model the proxy allows
    # but the provider does not reaches the provider's own check, which sends the fallback.
    # Wait for the route: before it is deployed the gateway answers 404, and only the
    # deployed route answers 400 for a request without a model.
    When I send a "POST" request to "${CTX:proxyAContext}/chat/completions" until status 400 with body:
      """
      {"messages":[]}
      """
    When I send a "POST" request to "${CTX:proxyAContext}/chat/completions" with body:
      """
      {"model":"gemini-1.5-pro","messages":[{"role":"user","content":"proxy-denied"}]}
      """
    Then the response should match the expected error response "model-access-control-denied"
    When I send a "POST" request to "${CTX:proxyAContext}/chat/completions" with body:
      """
      {"model":"gemini-2.5-pro","messages":[{"role":"user","content":"proxy-allowed"}]}
      """
    And I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/v1beta/models/gemini-2.5-flash:generateContent"
    Then the JSON response field "body" should contain "proxy-allowed"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/v1beta/models/gemini-2.5-pro:generateContent"
    Then the response status code should be 204

    # Proxy B, the policy before the transformer: 500, and nothing reaches the provider.
    When I send a "POST" request to "${CTX:proxyBContext}/chat/completions" until status 500 with body:
      """
      {"model":"gemini-2.5-flash","messages":[{"role":"user","content":"wrong-order"}]}
      """
    Then the response should match the expected error response "model-access-control-configuration-error"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/v1beta/models/gemini-2.5-flash:generateContent"
    Then the response body should not contain "wrong-order"

    When I delete the LLM proxy "${CTX:proxyAName}"
    Then the response should be successful
    When I delete the LLM proxy "${CTX:proxyBName}"
    Then the response should be successful
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario: Anthropic reads the model from the body, after the transformer and before it
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion         | ${CTX:gatewaySpecVersion}                  |
      | name               | ${CTX:providerName}                        |
      | displayName        | ${CTX:providerDisplayName}                 |
      | version            | ${CTX:providerVersion}                     |
      | template           | anthropic                                  |
      | spec.context       | ${CTX:providerContext}                     |
      | spec.upstream.url  | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode | allow_all                                  |
    Then the response status code should be 201
    # Proxy A: the transformer, then the policy. Proxy B: the policy first, which also works here,
    # because the OpenAI body already carries the model where the anthropic template reads it.
    When I create LLM proxy from "resources/templates/llm-proxy.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion} |
      | name                | ${CTX:proxyAName}         |
      | displayName         | ${CTX:proxyADisplayName}  |
      | version             | ${CTX:proxyAVersion}      |
      | context             | ${CTX:proxyAContext}      |
      | provider.id         | ${CTX:providerName}       |
      | spec.globalPolicies | [{"name":"openai-to-anthropic-transformer","version":"v0","params":{}},{"name":"model-access-control","version":"v0","params":{"models":["claude-sonnet-4-5","claude-haiku-4-5"],"fallback":{"model":"claude-haiku-4-5"}}}] |
    Then the response status code should be 201
    When I create LLM proxy from "resources/templates/llm-proxy.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion} |
      | name                | ${CTX:proxyBName}         |
      | displayName         | ${CTX:proxyBDisplayName}  |
      | version             | ${CTX:proxyBVersion}      |
      | context             | ${CTX:proxyBContext}      |
      | provider.id         | ${CTX:providerName}       |
      | spec.globalPolicies | [{"name":"model-access-control","version":"v0","params":{"models":["claude-sonnet-4-5"]}},{"name":"openai-to-anthropic-transformer","version":"v0","params":{}}] |
    Then the response status code should be 201

    # Proxy B: a denied model is rejected; a listed one reaches /v1/messages.
    # Wait for the route: before it is deployed the gateway answers 404, and only the
    # deployed route answers 400 for a request without a model.
    When I send a "POST" request to "${CTX:proxyBContext}/chat/completions" until status 400 with body:
      """
      {"messages":[]}
      """
    When I send a "POST" request to "${CTX:proxyBContext}/chat/completions" with body:
      """
      {"model":"claude-opus-4","messages":[{"role":"user","content":"b-denied"}]}
      """
    Then the response should match the expected error response "model-access-control-denied"
    When I send a "POST" request to "${CTX:proxyBContext}/chat/completions" with body:
      """
      {"model":"claude-sonnet-4-5","max_tokens":5,"messages":[{"role":"user","content":"b-listed"}]}
      """
    And I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/v1/messages"
    Then the JSON response field "body" should contain "b-listed"
    And the JSON response field "body" should contain "claude-sonnet-4-5"

    # Proxy A: a denied model goes to the fallback in the translated body.
    When I send a "POST" request to "${CTX:proxyAContext}/chat/completions" with body:
      """
      {"model":"claude-opus-4","max_tokens":5,"messages":[{"role":"user","content":"a-fallback"}]}
      """
    And I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/v1/messages"
    Then the JSON response field "body" should contain "a-fallback"
    And the JSON response field "body" should contain "claude-haiku-4-5"
    And the response body should not contain "claude-opus-4"

    When I delete the LLM proxy "${CTX:proxyAName}"
    Then the response should be successful
    When I delete the LLM proxy "${CTX:proxyBName}"
    Then the response should be successful
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario: A router picks the provider, and the policy reads the template of that provider
    When I generate a unique resource name from "mac-cov-gemini" and store it as "geminiName"
    And I generate a unique value from "mac-cov-gemini" and store it as "geminiDisplayName"
    And I generate a unique API version from "mac-cov-gemini" and store it as "geminiVersion"
    And I generate a unique API context from "/mac-cov-gemini" and store it as "geminiContext"
    And I generate a unique resource name from "mac-cov-proxy" and store it as "proxyName"
    And I generate a unique value from "mac-cov-proxy" and store it as "proxyDisplayName"
    And I generate a unique API version from "mac-cov-proxy" and store it as "proxyVersion"
    And I generate a unique API context from "/mac-cov-proxy" and store it as "proxyContext"
    # The primary provider reads the model from the body; the second one reads it from the path.
    And I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}                  |
      | name                | ${CTX:providerName}                        |
      | displayName         | ${CTX:providerDisplayName}                 |
      | version             | ${CTX:providerVersion}                     |
      | template            | openai                                     |
      | spec.context        | ${CTX:providerContext}                     |
      | spec.upstream.url   | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode  | allow_all                                  |
    Then the response status code should be 201
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}                  |
      | name                | ${CTX:geminiName}                          |
      | displayName         | ${CTX:geminiDisplayName}                   |
      | version             | ${CTX:geminiVersion}                       |
      | template            | gemini                                     |
      | spec.context        | ${CTX:geminiContext}                       |
      | spec.upstream.url   | ${CTX:captureUpstream}/${CTX:geminiName}   |
      | accessControl.mode  | allow_all                                  |
    Then the response status code should be 201
    When I create LLM proxy from "resources/templates/llm-proxy.yaml" with values:
      | apiVersion               | ${CTX:gatewaySpecVersion}                                       |
      | name                     | ${CTX:proxyName}                                                |
      | displayName              | ${CTX:proxyDisplayName}                                         |
      | version                  | ${CTX:proxyVersion}                                             |
      | context                  | ${CTX:proxyContext}                                             |
      | provider.id              | ${CTX:providerName}                                             |
      | spec.additionalProviders | [{"id":"${CTX:geminiName}","as":"${CTX:geminiName}"}]            |
      | spec.globalPolicies      | [{"name":"llm-header-router","version":"v0","params":{"mappings":[{"headerValue":"gemini","provider":"${CTX:geminiName}"}]}},{"name":"model-access-control","version":"v0","params":{"models":["gpt-4o","gemini-2.5-flash"]}}] |
    Then the response status code should be 201
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" until status 200 with body:
      """
      {"model":"gpt-4o","messages":[{"role":"user","content":"primary-listed"}]}
      """
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" with body:
      """
      {"model":"gpt-4","messages":[{"role":"user","content":"primary-denied"}]}
      """
    Then the response should match the expected error response "model-access-control-denied"
    # The router picks the second provider, whose template puts the model in the path.
    When I set header "x-provider" to "gemini"
    And I send a "POST" request to "${CTX:proxyContext}/v1beta/models/gemini-2.5-flash:generateContent" with body:
      """
      {"contents":[{"parts":[{"text":"second-listed"}]}]}
      """
    Then the response status code should be 200
    When I send a "POST" request to "${CTX:proxyContext}/v1beta/models/gemini-2.5-pro:generateContent" with body:
      """
      {"contents":[{"parts":[{"text":"second-denied"}]}]}
      """
    Then the response should match the expected error response "model-access-control-denied"
    When I delete the LLM proxy "${CTX:proxyName}"
    Then the response should be successful
    When I delete the LLM provider "${CTX:geminiName}"
    Then the response should be successful
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  # Known issue: the azure-openai and azureai-foundry templates do not map /openai/deployments/*
  # (https://github.com/wso2/api-manager/issues/5342). Passes once they do.
  @known-issue
  Scenario Outline: A deployment in the path of <template> is checked, and a denied one is replaced
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}                  |
      | name                | ${CTX:providerName}                        |
      | displayName         | ${CTX:providerDisplayName}                 |
      | version             | ${CTX:providerVersion}                     |
      | template            | <template>                                 |
      | spec.context        | ${CTX:providerContext}                     |
      | spec.upstream.url   | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode  | allow_all                                  |
      | spec.globalPolicies | [{"name":"model-access-control","version":"v0","params":{"models":["gpt-4o"],"fallback":{"mappings":[{"fromPattern":"gpt-4-.*","to":"gpt-4o"}]}}}] |
    Then the response status code should be 201
    # A listed deployment passes with its path unchanged.
    When I send a "POST" request to "${CTX:providerContext}/openai/deployments/gpt-4o/chat/completions?api-version=2024-10-21" until status 200 with body:
      """
      {"messages":[{"role":"user","content":"deployment-listed"}]}
      """
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/openai/deployments/gpt-4o/chat/completions"
    Then the JSON response field "body" should contain "deployment-listed"
    # A deployment no mapping matches is denied, and it never reaches the provider.
    When I send a "POST" request to "${CTX:providerContext}/openai/deployments/o1-preview/chat/completions?api-version=2024-10-21" with body:
      """
      {"messages":[{"role":"user","content":"deployment-denied"}]}
      """
    Then the response should match the expected error response "model-access-control-denied"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/openai/deployments/o1-preview/chat/completions"
    Then the response status code should be 204
    # A deployment a mapping matches is replaced in the path.
    When I send a "POST" request to "${CTX:providerContext}/openai/deployments/gpt-4-turbo/chat/completions?api-version=2024-10-21" with body:
      """
      {"messages":[{"role":"user","content":"deployment-mapped"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/openai/deployments/gpt-4o/chat/completions"
    Then the JSON response field "body" should contain "deployment-mapped"
    # The path is matched case-sensitively as the gateway does: another case that selects another
    # mapping when case is ignored is not a guess the policy makes, it is refused.
    When I send a "POST" request to "${CTX:providerContext}/openai/Deployments/o1-preview/chat/completions?api-version=2024-10-21" with body:
      """
      {"messages":[{"role":"user","content":"deployment-case"}]}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

    Examples:
      | template        |
      | azure-openai    |
      | azureai-foundry |

  # Known issue: the azure-openai and azureai-foundry templates do not map /openai/deployments/*
  # (https://github.com/wso2/api-manager/issues/5342). Passes once they do.
  @known-issue
  Scenario: After the OpenAI to Azure OpenAI transformer the deployment is checked
    Given I generate a unique resource name from "mac-pv-azure-proxy" and store it as "proxyName"
    And I generate a unique value from "mac-pv-azure-proxy" and store it as "proxyDisplayName"
    And I generate a unique API version from "mac-pv-azure-proxy" and store it as "proxyVersion"
    And I generate a unique API context from "/mac-pv-azure-proxy" and store it as "proxyContext"
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}                  |
      | name                | ${CTX:providerName}                        |
      | displayName         | ${CTX:providerDisplayName}                 |
      | version             | ${CTX:providerVersion}                     |
      | template            | azure-openai                               |
      | spec.context        | ${CTX:providerContext}                     |
      | spec.upstream.url   | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode  | allow_all                                  |
    Then the response status code should be 201
    When I create LLM proxy from "resources/templates/llm-proxy.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion} |
      | name                | ${CTX:proxyName}          |
      | displayName         | ${CTX:proxyDisplayName}   |
      | version             | ${CTX:proxyVersion}       |
      | context             | ${CTX:proxyContext}       |
      | provider.id         | ${CTX:providerName}       |
      | spec.globalPolicies | [{"name":"openai-to-azure-openai-transformer","version":"v0","params":{"apiVersion":"2024-10-21"}},{"name":"model-access-control","version":"v0","params":{"models":["gpt-4o"],"fallback":{"model":"gpt-4o"}}}] |
    Then the response status code should be 201
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" until status 200 with body:
      """
      {"model":"gpt-4o","messages":[{"role":"user","content":"proxy-listed"}]}
      """
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/openai/deployments/gpt-4o/chat/completions"
    Then the JSON response field "body" should contain "proxy-listed"
    When I send a "POST" request to "${CTX:proxyContext}/chat/completions" with body:
      """
      {"model":"o1-preview","messages":[{"role":"user","content":"proxy-denied"}]}
      """
    Then the response status code should be 200
    # The denied deployment must not be called: the transformer put it in the path.
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/openai/deployments/o1-preview/chat/completions"
    Then the response status code should be 204
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/openai/deployments/gpt-4o/chat/completions"
    Then the JSON response field "body" should contain "proxy-denied"
    When I delete the LLM proxy "${CTX:proxyName}"
    Then the response should be successful
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario Outline: A body model is checked on <template> paths that are not deployment paths
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}                  |
      | name                | ${CTX:providerName}                        |
      | displayName         | ${CTX:providerDisplayName}                 |
      | version             | ${CTX:providerVersion}                     |
      | template            | <template>                                 |
      | spec.context        | ${CTX:providerContext}                     |
      | spec.upstream.url   | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode  | allow_all                                  |
      | spec.globalPolicies | [{"name":"model-access-control","version":"v0","params":{"models":["gpt-4o"],"fallback":{"model":"gpt-4o"}}}] |
    Then the response status code should be 201
    # /openai/v1/... is not a deployment path, so the model is the body's.
    When I send a "POST" request to "${CTX:providerContext}/openai/v1/chat/completions" until status 200 with body:
      """
      {"model":"gpt-4o","messages":[{"role":"user","content":"body-listed"}]}
      """
    When I send a "POST" request to "${CTX:providerContext}/openai/v1/chat/completions" with body:
      """
      {"model":"o1-preview","messages":[{"role":"user","content":"body-denied"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/openai/v1/chat/completions"
    Then the JSON response field "body" should contain "body-denied"
    And the JSON response field "body" should contain "gpt-4o"
    And the response body should not contain "o1-preview"
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

    Examples:
      | template        |
      | azure-openai    |
      | azureai-foundry |

  # Known issue: the azure-openai and azureai-foundry templates do not map /openai/deployments/*
  # (https://github.com/wso2/api-manager/issues/5342). Passes once they do.
  @known-issue
  Scenario Outline: A body that names another model than the deployment in the path of <template> is rejected
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}                  |
      | name                | ${CTX:providerName}                        |
      | displayName         | ${CTX:providerDisplayName}                 |
      | version             | ${CTX:providerVersion}                     |
      | template            | <template>                                 |
      | spec.context        | ${CTX:providerContext}                     |
      | spec.upstream.url   | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode  | allow_all                                  |
      | spec.globalPolicies | [{"name":"model-access-control","version":"v0","params":{"models":["gpt-4o","o1-preview"]}}] |
    Then the response status code should be 201
    # The deployment is what Azure serves, so a body naming another model is refused, not read.
    When I send a "POST" request to "${CTX:providerContext}/openai/deployments/gpt-4o/chat/completions?api-version=2024-10-21" until status 200 with body:
      """
      {"model":"gpt-4o","messages":[{"role":"user","content":"same-model"}]}
      """
    When I send a "POST" request to "${CTX:providerContext}/openai/deployments/gpt-4o/chat/completions?api-version=2024-10-21" with body:
      """
      {"model":"o1-preview","messages":[{"role":"user","content":"other-model"}]}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/openai/deployments/gpt-4o/chat/completions"
    Then the JSON response field "body" should contain "same-model"
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

    Examples:
      | template        |
      | azure-openai    |
      | azureai-foundry |

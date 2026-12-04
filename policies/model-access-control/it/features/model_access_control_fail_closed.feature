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
Feature: Model access control fails closed on settings and templates the gateway cannot check up front
  As an API developer
  I want the policy to fail closed when its settings or the provider's template cannot be used
  So that a typo never lets a denied model through

  The gateway checks the policy's settings against the schema only. A regular expression, a
  capture group reference or a model name with a control character passes that check, so the
  route is deployed and every request on it must be refused. The same holds for a provider
  template whose model location the policy cannot read, or a fallback it cannot write into the body.

  Background:
    Given the gateway services are running
    And I authenticate using basic auth as "admin"
    And I resolve the "capture" service URL at "" and store it as "captureUpstream"
    And I generate a unique resource name from "mac-cov-provider" and store it as "providerName"
    And I generate a unique value from "mac-cov-provider" and store it as "providerDisplayName"
    And I generate a unique API version from "mac-cov-provider" and store it as "providerVersion"
    And I generate a unique API context from "/mac-cov-provider" and store it as "providerContext"
    And I generate a unique resource name from "mac-cov-template" and store it as "templateName"
    And I generate a unique value from "mac-cov-template" and store it as "templateDisplayName"

  Scenario Outline: A setting only the policy can check makes every request on the route fail closed
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}                  |
      | name                | ${CTX:providerName}                        |
      | displayName         | ${CTX:providerDisplayName}                 |
      | version             | ${CTX:providerVersion}                     |
      | template            | openai                                     |
      | spec.context        | ${CTX:providerContext}                     |
      | spec.upstream.url   | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode  | allow_all                                  |
      | spec.globalPolicies | [{"name":"model-access-control","version":"v0","params":<params>}] |
    Then the response status code should be 201
    # Even a listed model is refused: the route has no policy chain.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 500 with body:
      """
      {"model":"gpt-4o","messages":[{"role":"user","content":"never-forwarded"}]}
      """
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/chat/completions"
    Then the response status code should be 204
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

    Examples:
      | case                          | params                                                                                                  |
      | invalid model pattern         | {"models":["gpt-4o"],"modelPatterns":["("]}                                                              |
      | invalid fromPattern           | {"models":["gpt-4o"],"fallback":{"mappings":[{"fromPattern":"(","to":"gpt-4o"}]}}                        |
      | group the pattern lacks       | {"models":["gpt-4o"],"fallback":{"mappings":[{"fromPattern":"a-(.*)","to":"$2"}]}}                       |
      | unterminated reference        | {"models":["gpt-4o"],"fallback":{"mappings":[{"fromPattern":"a-(.*)","to":"${1"}]}}                      |
      | empty reference               | {"models":["gpt-4o"],"fallback":{"mappings":[{"fromPattern":"a-(.*)","to":"${}"}]}}                      |
      | name the pattern does not set | {"models":["gpt-4o"],"fallback":{"mappings":[{"fromPattern":"a-(.*)","to":"${nope}"}]}}                  |
      | reference with a leading zero | {"models":["gpt-4o"],"fallback":{"mappings":[{"fromPattern":"a-(.*)","to":"$01"}]}}                      |
      | control character in a model  | {"models":["gpt\u0001-4o"]}                                                                              |
      | control character in a target | {"models":["gpt-4o"],"fallback":{"model":"gpt\u0001-4o"}}                                                |

  Scenario Outline: A provider template whose model location the policy cannot read fails closed
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion        | ${CTX:gatewaySpecVersion}   |
      | name              | ${CTX:templateName}         |
      | displayName       | ${CTX:templateDisplayName}  |
      | spec.requestModel | <requestModel>              |
    Then the response status code should be 201
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}                  |
      | name                | ${CTX:providerName}                        |
      | displayName         | ${CTX:providerDisplayName}                 |
      | version             | ${CTX:providerVersion}                     |
      | template            | ${CTX:templateName}                        |
      | spec.context        | ${CTX:providerContext}                     |
      | spec.upstream.url   | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode  | allow_all                                  |
      | spec.globalPolicies | [{"name":"model-access-control","version":"v0","params":{"models":["m-allowed"]}}] |
    Then the response status code should be 201
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 500 with body:
      """
      {"model":"m-allowed","messages":[]}
      """
    Then the response should match the expected error response "model-access-control-configuration-error"
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful
    When I delete the LLM provider template "${CTX:templateName}"
    Then the response should be successful

    Examples:
      | case                        | requestModel                                                          |
      | header with a space         | {"location":"header","identifier":"bad name"}                         |
      | header named like a pseudo  | {"location":"header","identifier":":path"}                            |
      | header with a separator     | {"location":"header","identifier":"x(model)"}                         |
      | query name with a delimiter | {"location":"queryParam","identifier":"a&b"}                          |
      | the document root           | {"location":"payload","identifier":"$"}                               |
      | index out of range          | {"location":"payload","identifier":"$.a[99999999999999999999].b"}     |
      | index behind a dashed key   | {"location":"payload","identifier":"$.a-b[0].c"}                      |
      | invalid path expression     | {"location":"pathParam","identifier":"("}                             |
      | recursive descent           | {"location":"payload","identifier":"$..model"}                        |
      | wildcard index              | {"location":"payload","identifier":"$.a[*].b"}                        |
      | bracket notation            | {"location":"payload","identifier":"$['a']"}                          |
      | class closing a group       | {"location":"pathParam","identifier":"(?<=[)]m/)[^/]+"}               |
      | unterminated lookbehind     | {"location":"pathParam","identifier":"(?<=model/"}                    |
      | empty lookbehind            | {"location":"pathParam","identifier":"(?<=)(x)"}                      |
      | nested group in lookbehind  | {"location":"pathParam","identifier":"(?<=(a)b)[^/]+"}                |
      | lookbehind with a class     | {"location":"pathParam","identifier":"(?<=[(]m/)[^/]+"}               |

  Scenario: A resource mapping the policy cannot read fails every request closed
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion            | ${CTX:gatewaySpecVersion}                                                                  |
      | name                  | ${CTX:templateName}                                                                        |
      | displayName           | ${CTX:templateDisplayName}                                                                 |
      | spec.requestModel     | {"location":"payload","identifier":"$.model"}                                              |
      | spec.resourceMappings | {"resources":[{"resource":"/bad/*","requestModel":{"location":"header","identifier":"bad name"}}]} |
    Then the response status code should be 201
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}                  |
      | name                | ${CTX:providerName}                        |
      | displayName         | ${CTX:providerDisplayName}                 |
      | version             | ${CTX:providerVersion}                     |
      | template            | ${CTX:templateName}                        |
      | spec.context        | ${CTX:providerContext}                     |
      | spec.upstream.url   | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode  | allow_all                                  |
      | spec.globalPolicies | [{"name":"model-access-control","version":"v0","params":{"models":["m-allowed"]}}] |
    Then the response status code should be 201
    # Even a path no bad mapping matches is refused: the template is read as a whole.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 500 with body:
      """
      {"model":"m-allowed","messages":[]}
      """
    Then the response should match the expected error response "model-access-control-configuration-error"
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful
    When I delete the LLM provider template "${CTX:templateName}"
    Then the response should be successful

  Scenario: A fallback that cannot be written into a multipart body is a configuration fault
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}                  |
      | name                | ${CTX:providerName}                        |
      | displayName         | ${CTX:providerDisplayName}                 |
      | version             | ${CTX:providerVersion}                     |
      | template            | openai                                     |
      | spec.context        | ${CTX:providerContext}                     |
      | spec.upstream.url   | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode  | allow_all                                  |
      | spec.globalPolicies | [{"name":"model-access-control","version":"v0","params":{"models":["gpt-4o"],"fallback":{"model":"a--XB"}}}] |
    Then the response status code should be 201
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 200 with body:
      """
      {"model":"gpt-4o","messages":[]}
      """
    # The fallback holds the boundary of the body, so writing it would end the part early.
    When I set header "Content-Type" to "multipart/form-data; boundary=XB"
    And I send a "POST" request to "${CTX:providerContext}/audio/transcriptions" with the base64 body "LS1YQg0KQ29udGVudC1EaXNwb3NpdGlvbjogZm9ybS1kYXRhOyBuYW1lPSJtb2RlbCINCg0Kd2hpc3Blci1kZW5pZWQNCi0tWEItLQ0K"
    Then the response should match the expected error response "model-access-control-configuration-error"
    # A boundary of more than 70 characters is refused before any rewrite.
    When I set header "Content-Type" to "multipart/form-data; boundary=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
    And I send a "POST" request to "${CTX:providerContext}/audio/transcriptions" with the base64 body "LS1CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQg0KQ29udGVudC1EaXNwb3NpdGlvbjogZm9ybS1kYXRhOyBuYW1lPSJtb2RlbCINCg0Kd2hpc3Blci1kZW5pZWQNCi0tQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkItLQ0K"
    Then the response should match the expected error response "model-access-control-invalid-model"
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

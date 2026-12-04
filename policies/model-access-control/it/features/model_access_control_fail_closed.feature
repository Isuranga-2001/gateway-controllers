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
Feature: Model access control, settings and templates the gateway cannot check up front
  As an API developer
  I want the policy to fail closed when its settings or the provider's template cannot be used
  So that a typo never lets a denied model through

  The gateway checks the policy's settings against the schema only. A regular expression, a
  capture group reference or a model name with a control character passes that check, so the
  route is deployed and every request on it must be refused. The same holds for a provider
  template whose model location the policy cannot read.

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

  Scenario: Expansion forms and the case rules of patterns
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}                  |
      | name                | ${CTX:providerName}                        |
      | displayName         | ${CTX:providerDisplayName}                 |
      | version             | ${CTX:providerVersion}                     |
      | template            | openai                                     |
      | spec.context        | ${CTX:providerContext}                     |
      | spec.upstream.url   | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode  | allow_all                                  |
      | spec.globalPolicies | [{"name":"model-access-control","version":"v0","params":{"mode":"deny","models":["gpt-4"],"modelPatterns":["(?-i)Legacy-.*","old-.*","tail-.*"],"fallback":{"mappings":[{"fromPattern":"old-(.*)","to":"cost-$$-$1"},{"fromPattern":"Legacy-(?P<rest>.*)","to":"new-${rest}"},{"fromPattern":"(?i)GPT-4","to":"gpt-4o"},{"fromPattern":"tail-(.*)","to":"kept$"}]}}}] |
    Then the response status code should be 201
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 200 with body:
      """
      {"model":"free","messages":[{"role":"user","content":"ready"}]}
      """
    # "$$" is a literal dollar sign, and "$1" is the first group.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"model":"old-x","messages":[{"role":"user","content":"dollar"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/chat/completions"
    Then the JSON response field "body" should contain "cost-$-x"
    And the JSON response field "body" should contain "dollar"
    # A named group, and a pattern with (?-i): "Legacy-a" is denied, "legacy-a" is not.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"model":"Legacy-a","messages":[{"role":"user","content":"named"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/chat/completions"
    Then the JSON response field "body" should contain "new-a"
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"model":"legacy-a","messages":[{"role":"user","content":"lower-case"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/chat/completions"
    Then the JSON response field "body" should contain "legacy-a"
    And the JSON response field "body" should contain "lower-case"
    # An exact name ignores case; (?i) in a fromPattern makes it ignore case too.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"model":"GPT-4","messages":[{"role":"user","content":"exact-case"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/chat/completions"
    Then the JSON response field "body" should contain "gpt-4o"
    And the JSON response field "body" should contain "exact-case"
    # A lone "$" at the end of a target is kept as it is.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"model":"tail-1","messages":[{"role":"user","content":"lone-dollar"}]}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/chat/completions"
    Then the JSON response field "body" should contain "kept$"
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

  Scenario: Requests with no model skip the check
    When I create LLM provider from "resources/templates/llm-provider.yaml" with values:
      | apiVersion          | ${CTX:gatewaySpecVersion}                  |
      | name                | ${CTX:providerName}                        |
      | displayName         | ${CTX:providerDisplayName}                 |
      | version             | ${CTX:providerVersion}                     |
      | template            | openai                                     |
      | spec.context        | ${CTX:providerContext}                     |
      | spec.upstream.url   | ${CTX:captureUpstream}/${CTX:providerName} |
      | accessControl.mode  | allow_all                                  |
      | spec.globalPolicies | [{"name":"model-access-control","version":"v0","params":{"models":["gpt-4o"],"onMissingModel":"skip"}}] |
    Then the response status code should be 201
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" until status 200 with body:
      """
      {"model":"gpt-4o","messages":[{"role":"user","content":"ready"}]}
      """
    # DELETE and OPTIONS with no body carry no model: skipped.
    And I send a "DELETE" request to "${CTX:providerContext}/files/f-1"
    Then the response status code should be 200
    When I send a "OPTIONS" request to "${CTX:providerContext}/models"
    Then the response status code should be 200
    # A text body with an identity encoding is still text: it could carry a model, so it is not skipped.
    When I set header "Content-Type" to "text/plain"
    And I set header "Content-Encoding" to "identity"
    And I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      model=gpt-4
      """
    Then the response should match the expected error response "model-access-control-invalid-model"
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful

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

  Scenario: Odd paths, queries, bodies and forms against a template with path, query, header and nested locations
    When I create LLM provider template from "resources/templates/llm-provider-template.yaml" with values:
      | apiVersion            | ${CTX:gatewaySpecVersion}                                        |
      | name                  | ${CTX:templateName}                                              |
      | displayName           | ${CTX:templateDisplayName}                                       |
      | spec.requestModel     | {"location":"payload","identifier":"$.request.model"}            |
      | spec.resourceMappings | {"resources":[{"resource":"/m/*","requestModel":{"location":"pathParam","identifier":"(?<=/m/)[^/]+"}},{"resource":"/n/*","requestModel":{"location":"pathParam","identifier":"n/[^/]+"}},{"resource":"/d/*","requestModel":{"location":"pathParam","identifier":"d/([^/]+)/x"}},{"resource":"/q/*","requestModel":{"location":"queryParam","identifier":"model"}},{"resource":"/q/deep/*","requestModel":{"location":"payload","identifier":"$.request.model"}},{"resource":"/f/*","requestModel":{"location":"payload","identifier":"$.a.b"}}]} |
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
      | spec.globalPolicies | [{"name":"model-access-control","version":"v0","params":{"models":["m-allowed","m-fb"],"onMissingModel":"skip","fallback":{"mappings":[{"fromPattern":"dots","to":".."},{"fromPattern":"n/nogroup","to":"m-fb"},{"fromPattern":"m-denied","to":"m-fb"}]}}}] |
    Then the response status code should be 201
    When I send a "POST" request to "${CTX:providerContext}/m/m-allowed/invoke" until status 200 with body:
      """
      {"tag":"ready"}
      """
    # A fallback that cannot be written as a path segment is a configuration fault, not a pass.
    When I send a "POST" request to "${CTX:providerContext}/m/dots/invoke" with body:
      """
      {"tag":"dot-target"}
      """
    Then the response should match the expected error response "model-access-control-configuration-error"
    # A path expression without a capture group cannot be rewritten.
    When I send a "POST" request to "${CTX:providerContext}/n/nogroup" with body:
      """
      {"tag":"no-group"}
      """
    Then the response should match the expected error response "model-access-control-configuration-error"
    # A path that matches the expression twice names two models.
    When I send a "POST" request to "${CTX:providerContext}/d/m-allowed/x/d/m-denied/x" with body:
      """
      {"tag":"two-matches"}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"
    # Dot segments and bad escapes in the path.
    When I send a "POST" request to "${CTX:providerContext}/m/%2e%2e/invoke" with body:
      """
      {"tag":"dot-escape"}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"
    # An escaped percent sign is part of the name: "m%allowed" is not listed.
    When I send a "POST" request to "${CTX:providerContext}/m/m%25allowed/invoke" with body:
      """
      {"tag":"kept-escape"}
      """
    Then the response should match the expected error response "model-access-control-denied"
    # Of two wildcard resources the longer one wins: /q/deep/* reads the body, /q/* the query.
    When I send a "POST" request to "${CTX:providerContext}/q/deep/run?model=m-denied" with body:
      """
      {"request":{"model":"m-denied"},"tag":"longer-wins"}
      """
    Then the response status code should be 200
    When I send a "GET" request to the "capture" service at "/test/captured?path=/${CTX:providerName}/q/deep/run"
    Then the JSON response field "body" should contain "longer-wins"
    And the JSON response field "body" should contain "m-fb"
    And the JSON response field "query" should be "model=m-denied"
    # A query with a bad escape, and one that holds the model twice.
    When I send a "POST" request to "${CTX:providerContext}/q/x?model=%zz" with body:
      """
      {"tag":"bad-query"}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"
    When I send a "POST" request to "${CTX:providerContext}/q/x?model=m-allowed&model=m-denied" with body:
      """
      {"tag":"two-queries"}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"
    # JSON that ends early or breaks in a value the policy skips.
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"request":{"model":"m-allowed"
      """
    Then the response should match the expected error response "model-access-control-invalid-model"
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"other":[1,2,],"request":{"model":"m-allowed"}}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"
    When I send a "POST" request to "${CTX:providerContext}/chat/completions" with body:
      """
      {"request":{"model":"m-allowed",},"x":1}
      """
    Then the response should match the expected error response "model-access-control-invalid-model"
    # A form cannot carry a nested location such as $.a.b.
    When I set header "Content-Type" to "application/x-www-form-urlencoded"
    And I send a "POST" request to "${CTX:providerContext}/f/run" with body:
      """
      a=1
      """
    Then the response should match the expected error response "model-access-control-invalid-model"
    When I set header "Content-Type" to "multipart/form-data; boundary"
    And I send a "POST" request to "${CTX:providerContext}/f/run" with body:
      """
      a=1
      """
    Then the response should match the expected error response "model-access-control-invalid-model"
    When I delete the LLM provider "${CTX:providerName}"
    Then the response should be successful
    When I delete the LLM provider template "${CTX:templateName}"
    Then the response should be successful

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

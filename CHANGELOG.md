## [3.12.0](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.11.3...v3.12.0) (2026-12-24)

### :sparkles: Features

* one authorization server for a shop with a separate admin host ([259d5ce](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/259d5cebe3e6454893ec5a1bd981b5af55da716a))
* **security:** end a refresh token family after refresh_family_ttl ([0eb96a8](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/0eb96a88bdcb33b4d93bc75fbaa7630ce9ac2e82))

### :bug: Fixes

* count the family lifetime in seconds across a clock change ([d0ede52](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/d0ede522026e44a456d997a0b56783629797a78b))

### :white_check_mark: Tests

* pin the family lifetime setting and the start of older authorizations ([5c22ba6](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/5c22ba6e2e0300c7a9d35bec7589218ed43c67f4))

## [3.11.3](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.11.2...v3.11.3) (2026-12-24)

### :bug: Fixes

* **security:** bound client registration and refuse an unknown scope of 0 ([29602f6](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/29602f6b03a30f3fb2781ba21b26199c35d10474))

### :white_check_mark: Tests

* pin the registration limit, the scope list and the cache headers ([63274ee](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/63274ee3d14010336c2d9dc7d2d4d870c242ddc3))

## [3.11.2](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.11.1...v3.11.2) (2026-12-23)

### :repeat: Chores

* **deps:** update dependency phpstan/phpstan to ^2.4.1 ([6e96082](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/6e96082d18017a7be4b8cd685363bdc51b89f15f))

## [3.11.1](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.11.0...v3.11.1) (2026-12-22)

### :repeat: Chores

* **deps:** update dependency phpstan/phpstan-doctrine to ^2.1.10 ([79e3a01](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/79e3a0198b7b9180d1c051358b77fae7d5d2d5c7))

## [3.11.0](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.10.2...v3.11.0) (2026-12-22)

### :sparkles: Features

* **portal-sso:** confirm one action afresh at the portal (step-up) ([2eb418f](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/2eb418fff30ed4f206f1fb3e57bf4c4b94dd06a4))

### :repeat: Continuous Integrations

* make security scanning a gate on this Tier A repository (I-804) ([67309a7](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/67309a737ae9a535d9057defae7708fc9f4ae944))

## [3.10.2](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.10.1...v3.10.2) (2026-12-21)

### :bug: Fixes

* **deps:** update dependency twig/twig to ^3.32.1 [security] ([535447e](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/535447e273aa49ed2804cf1d79171733a636ae7d))

## [3.10.1](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.10.0...v3.10.1) (2026-12-20)

### :bug: Fixes

* **deps:** update dependency twig/twig to ^3.32.0 ([708ffd3](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/708ffd3bd27d9a0cff5edaf2c87128cd86558722))

## [3.10.0](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.9.5...v3.10.0) (2026-12-20)

### :sparkles: Features

* **portal-sso:** admit the platform team as full admins ([8af7f73](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/8af7f7379b52fe4b0f65f794f21fda5bc8be7791))

### :repeat: Continuous Integrations

* GitHub token for the mirror from OpenBao ([1cf79a2](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/1cf79a20c1fbdd03034ae8f35ce9eeb74c5b3c63))

## [3.9.5](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.9.4...v3.9.5) (2026-12-11)

### :repeat: Chores

* **deps:** update dependency phpstan/phpstan-doctrine to ^2.1.9 ([d772a23](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/d772a23ffcd9064ab3f0a84bcaa89dadf06f3276))

## [3.9.4](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.9.3...v3.9.4) (2026-12-10)

### :bug: Fixes

* **deps:** update dependency sylius/resource-bundle to ^1.14.3 ([cc1f628](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/cc1f628de78c52a03562b83617af53f180a1adb4))

## [3.9.3](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.9.2...v3.9.3) (2026-12-10)

### :repeat: Chores

* **deps:** update dependency phpstan/phpstan-doctrine to ^2.1.8 ([b8b2be3](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/b8b2be3deda546b9a2cb4a986d2d2c3c6f1d7f59))

## [3.9.2](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.9.1...v3.9.2) (2026-12-09)

### :repeat: Chores

* **deps:** update dependency phpstan/phpstan-doctrine to ^2.1.7 ([f7b3ca0](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/f7b3ca07e6ece1207595344250697765e1c93e66))

## [3.9.1](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.9.0...v3.9.1) (2026-12-09)

### :bug: Fixes

* **discovery:** leave the bare protected resource metadata to Poppy ([6955fe2](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/6955fe238886a439de6bf7b6d01623749b9a5930))

## [3.9.0](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.8.0...v3.9.0) (2026-12-09)

### :sparkles: Features

* **oauth:** fetch client metadata documents through KOH_MCP_METADATA_PROXY ([52826d5](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/52826d5998601016c3b31ea815df1ae5e1d963f7))

## [3.8.0](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.7.0...v3.8.0) (2026-12-08)

### :sparkles: Features

* **security:** refuse MCP access tokens without audience after a bounded, logged grace ([f4fdb8d](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/f4fdb8d87bca13b4f395e9011b2387441c0a5c6e))

### :memo: Documentation

* **security:** name the release that binds CLI tokens ([8841c88](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/8841c88f166df51ffa02d5571f15ea6abd525d68))

## [3.7.0](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.6.0...v3.7.0) (2026-12-08)

### :sparkles: Features

* **oauth:** accept clients by Client ID Metadata Document with an SSRF-safe fetch ([adba5f3](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/adba5f309665b52cc7473b952f1db551c614abf0))

## [3.6.0](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.5.2...v3.6.0) (2026-12-08)

### :sparkles: Features

* **security:** name the scopes to request in the 401 challenge of the MCP endpoint ([3d073d1](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/3d073d15a152824eeea2523b416c0551282a542c))
* **authorize:** return the RFC 9207 iss parameter on every authorization response ([494c412](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/494c412d094812828df3a285e82aeb1dec96d64e))

## [3.5.2](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.5.1...v3.5.2) (2026-12-08)

### :bug: Fixes

* **portal-sso:** refuse every non-portal login of a portal account ([2061a6c](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/2061a6c816e6e6e8cd7e0930d73823b586b2e664))
* **portal-sso:** end a portal account's MCP credentials with the person's logout ([fbec3b7](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/fbec3b7f4f2773288be88bf9d968fc1d358540cb))
* **portal-sso:** answer a password reset request for a portal account like an unknown address ([ca552b4](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/ca552b479f02de007ee2e735867acee4a880e229))

### :white_check_mark: Tests

* **portal-sso:** cover the identity store, link revocation and a lost logout race ([1f456b8](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/1f456b818863e2c17c1f3cb51da40e683979374c))
* **portal-sso:** a subject-only logout token ends every session of the person ([904623f](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/904623f1de7cbc4d1eb33e59bea65d27467b661d))

## [3.5.1](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.5.0...v3.5.1) (2026-12-08)

### :bug: Fixes

* **deps:** update dependency twig/twig to ^3.31.1 [security] ([3900aaf](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/3900aaf246e09398217a01b22941bf2144383535))

## [3.5.0](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.4.1...v3.5.0) (2026-12-08)

### :sparkles: Features

* **portal-sso:** sign in to the admin through the customer portal ([0796f6d](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/0796f6d5488d3101d1495eb19c2ce23fffbf6fda))
* **portal-exchange:** verify portal id_tokens and logout tokens for another audience ([bf80022](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/bf80022ec9264b9a307ef50813135233c3427e2b))

### :bug: Fixes

* **portal-sso:** check the redirect iss and answer a repeated logout as done ([e2d3955](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/e2d395536891328cf451df0f7b5bbc3a69cf1db4))

### :zap: Refactor

* **portal-sso:** start the portal sign-in from a GET form ([d1067f1](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/d1067f1e4681a0d0247121c566ea310afd29cafe))

### :white_check_mark: Tests

* **portal-sso:** pin audit records, parser edges and the certificate chain limit ([8c92996](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/8c929964e937e2ff6f6a703a417724b11711dbd3))

## [3.4.1](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.4.0...v3.4.1) (2026-12-06)

### :bug: Fixes

* **deps:** update dependency symfony/http-client-contracts to ^3.8.1 ([823df4a](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/823df4ac3d57f1e3ddbe76c664cd808ed48a94a8))

## [3.4.0](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.3.2...v3.4.0) (2026-12-06)

### :sparkles: Features

* **portal-exchange:** RFC 8693 token exchange for the portal gateway ([78dd787](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/78dd7872358c433cfef5ed92893fb5c2b9961e11))

### :white_check_mark: Tests

* **portal-exchange:** give the SQLite entity manager a proxy directory on PHP 8.3 ([dcbf6a8](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/dcbf6a8824151eb7e0594b88a6a1753b6721fea7))

## [3.3.2](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.3.1...v3.3.2) (2026-12-05)

### :repeat: Chores

* **deps:** update dependency phpstan/phpstan to ^2.4.0 ([c52fb36](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/c52fb36d2550044fa56c7a973c91cbdc5e986242))

## [3.3.1](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.3.0...v3.3.1) (2026-12-04)

### :repeat: Chores

* **deps:** update composer packages ([d2d83b8](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/d2d83b83ce9faa52c9c5b80e53a4fffaad0fc806))
* **deps:** allow PHPUnit 13 beside 11.5 ([cf55161](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/cf5516198590361ae60205e6e61db981b026a1d1))

## [3.3.0](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.2.9...v3.3.0) (2026-11-25)

### :sparkles: Features

* serve RFC 9728 metadata at the path-inserted location ([ff424ff](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/ff424ff21e57f8436b9d25eab9ae29bd4372bbb6))

## [3.2.9](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.2.8...v3.2.9) (2026-11-20)

### :repeat: Chores

* **deps:** update dependency phpstan/phpstan to ^2.3.7 ([21be8c9](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/21be8c90c39f7a4e07a139afe64468d70c2c3b07))

## [3.2.8](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.2.7...v3.2.8) (2026-11-17)

### :bug: Fixes

* **composer:** point homepage at the package page ([85f0e0f](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/85f0e0f64643668c63c22fbc1d44717c3d264647))

## [3.2.7](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.2.6...v3.2.7) (2026-11-17)

### :repeat: Chores

* **deps:** update dependency phpstan/phpstan to ^2.3.6 ([86e7e81](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/86e7e817db61c7d029ed2c9645fb3e8f436729a9))

## [3.2.6](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.2.5...v3.2.6) (2026-11-14)

### :repeat: Chores

* **deps:** update dependency phpunit/phpunit to ^11.5.58 ([924ae09](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/924ae090ccd2f330927691e0798edacd79383aa4))

## [3.2.5](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.2.4...v3.2.5) (2026-11-13)

### :bug: Fixes

* **deps:** update dependency doctrine/doctrine-bundle to ^2.19.4 ([b423685](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/b423685e318c839d9c9f34338717ddabc6dfcde7))

## [3.2.4](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.2.3...v3.2.4) (2026-11-08)

### :repeat: Chores

* **deps:** update dependency phpstan/phpstan-doctrine to ^2.1.2 ([1d2389c](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/1d2389c1d10991a2c7da4964a023712e9097c947))

## [3.2.3](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.2.2...v3.2.3) (2026-11-05)

### :repeat: Chores

* give every renovate.json package rule the 7 day minimumReleaseAge ([93a249a](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/93a249a307bfc7cb09b36f1093df2f2299ba5f3d))
* use the 7 day minimumReleaseAge the semgrep rule requires ([260a82b](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/260a82b794f11d0d40e95cae0e583b3b0e0ce4eb))

## [3.2.2](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.2.1...v3.2.2) (2026-11-05)

### :repeat: Chores

* satisfy the markdown lint and semgrep gates ([4b151b8](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/4b151b8be339684da93fe7d82cb1f4b5540d6fb8))

## [3.2.1](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.2.0...v3.2.1) (2026-11-05)

### :bug: Fixes

* **deps:** update composer packages ([7548a4c](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/7548a4c9024179ec95e25e925be144eef19a0798))

## [3.2.0](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.1.3...v3.2.0) (2026-11-05)

### :sparkles: Features

* **auth:** implement auth.md v0.6.0 agent registration with an admin claim ([ede0993](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/ede09933e0dd6d62dc2754172cea3f7614cc58a9))

## [3.1.3](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.1.2...v3.1.3) (2026-11-04)

### :bug: Fixes

* **security:** refuse a disabled administrator's MCP tokens ([6a008af](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/6a008af151a2e03785e258ce5c4fcff33b2eb133))

## [3.1.2](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.1.1...v3.1.2) (2026-11-01)

### :repeat: Chores

* **deps:** update dependency phpstan/phpstan-doctrine to ^2.1.0 ([dc1b10c](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/dc1b10c537366089a06ee49c663a4663e3a998af))

## [3.1.1](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.1.0...v3.1.1) (2026-10-30)

### :bug: Fixes

* **deps:** update composer packages ([c258f4a](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/c258f4aa18288601b44cb98855b7af407ef2f90b))

## [3.1.0](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.0.16...v3.1.0) (2026-10-29)

### :sparkles: Features

* **security:** rate limit /_mcp per credential ([1ea0f11](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/1ea0f11ca25634115dfbd21170fb6d654d829381))

## [3.0.16](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.0.15...v3.0.16) (2026-10-25)

### :repeat: Chores

* **deps:** update dependency phpstan/phpstan to ^2.3.2 ([2da6344](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/2da63442ba5f4af0abaa41365c297385aa6cf205))

## [3.0.15](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.0.14...v3.0.15) (2026-10-24)

### :bug: Fixes

* **deps:** update dependency doctrine/doctrine-bundle to ^2.19.2 ([6ba9180](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/6ba9180700431c6444754e230ded2a051e2d14dc))

### :repeat: Continuous Integrations

* follow components on the rolling major tag ([d9d485c](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/d9d485ce102a16890af0d471eccc037c3e4a212f))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.43 ([5a81384](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/5a81384071b6f37195a0a7afb242d2f404590845))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.42 ([d384fbb](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/d384fbb7fd26763f1329ac25e54ad45dfb96d375))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.41 ([083c22e](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/083c22e3c134ebde4e6c7ff3a9dc618427f92c4a))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.40 ([c2db5c7](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/c2db5c7c0dfebbd6bb131691480eee9a9dfbfc81))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.39 ([1b5ff99](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/1b5ff995551c8f621b2b762328b9dc0a713635a5))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.38 ([501c439](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/501c43930485dcbbb3d646a415b4cf28e63961f4))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.36 ([7b36fb7](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/7b36fb7636a4de55b4da1ee49c511635e895fec5))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.34 ([3a84996](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/3a84996e798400c5ccaff148e38eabac91012925))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.33 ([277f773](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/277f7735b2242918013098edb25813a58e265bd6))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.32 ([8d1c31f](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/8d1c31f28e06cf13592b9fbd320ad69d7b81b988))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.31 ([693098a](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/693098aa941a367381874d29d96e203e3e26b2f2))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.30 ([cbf4670](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/cbf4670f91b0f053966c2131d5bf5a9921555539))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.29 ([ae0c40b](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/ae0c40b9abbc525c3b42618ad9ed857c7215d28d))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.28 ([8f56bcb](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/8f56bcbfa5f76c13593ba542e76388ae29057e58))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.27 ([c2f3d27](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/c2f3d2777b0fa38ca2453b958527f29e64abf799))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.26 ([f37df55](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/f37df551bf5066ccdf6aa102e8f8d1637d9e9735))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.25 ([c3f41a5](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/c3f41a5166615fc3963b819e70d9ebd14684af27))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.24 ([f15115e](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/f15115eaee882066485a453ee177daa6724337cd))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.23 ([e82bb4c](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/e82bb4c4fd828c880186cd7e9103aa7e10d5054d))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.22 ([1cf69e8](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/1cf69e8ffb8596a6bb5dd135d55704e6765d6645))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.21 ([5966556](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/59665564dbdf2a8c0285bcadebfc9f343055f8aa))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.20 ([e84fd00](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/e84fd0084bd9b07341a4d8ce4d9e5396959b5161))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.19 ([9cc0c65](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/9cc0c654a6147561a7ce0718f4c5caa96455a48b))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.18 ([a5c6556](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/a5c65566cace21c5b1d5be658a70f34abacd92bf))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.17 ([c4ce122](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/c4ce122b44c01b493cf4df0b76334f0e4251c3d0))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.15 ([ca78c77](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/ca78c77b38789ffc067f74810ff51f0e486c4714))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.14 ([71d191d](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/71d191d9bd0416792e9c116761dea2512dea6eff))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.13 ([6c18a1a](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/6c18a1a47a2c1066f03d7d92bd73b5092bf94ad3))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.12 ([ca2e1cc](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/ca2e1cc2a99ae6a668e1a1cb2615061814061220))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.11 ([89c78fc](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/89c78fc6f2c54c9a6453217b63016b91f8bbbb71))

## [3.0.14](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.0.13...v3.0.14) (2026-10-20)

### :bug: Fixes

* **deps:** restore the doctrine/orm floor ^3.6.9 ([71ebb49](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/71ebb498df797d498ff98e678d5c72b65bcf5785))

### :repeat: Continuous Integrations

* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.10 ([f9f425d](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/f9f425db3de1aa84e0bc17830db921890e44f542))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.9 ([fc87233](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/fc872331d0f0e3771f6a8a5c938bf73e38168af6))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.8 ([603209f](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/603209ffc13222884eae0b642a217796a2f42c59))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.7 ([ad07ccb](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/ad07ccb25d016ec235921463cb4a977ec5c62e4c))

## [3.0.13](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.0.12...v3.0.13) (2026-10-18)

### :bug: Fixes

* admit PHP 8.3 and test the floor on it ([bc26089](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/bc2608988ba8fa9e5773d624e527c0073c37c655))

### :repeat: Continuous Integrations

* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.6 ([32e4781](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/32e4781cd031474b3c2d232ffa0e421d890c38b6))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.5 ([a9afa97](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/a9afa975063d3134a9c4c17ac0c69d89137ef873))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.4 ([0277102](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/02771027ca29c3d419713e39ca239e338356141d))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.3 ([518af76](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/518af767e01d46d54c4d492e42922b02d22b9d7f))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.2 ([c494260](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/c4942603d695e63bbdde94cf632aad6f9eec9090))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.1 ([1310134](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/1310134ef3c50cdafbe3a5da799e495572ee71a9))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.40.0 ([e97d8e5](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/e97d8e5e95d055f2b7bb5cac3c8dae7c274eaa2d))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.39.15 ([514cf2c](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/514cf2c91857cc127491ca0b8bf8b06ad9d9db8d))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.39.14 ([fe58e6a](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/fe58e6aedae48acbf6b95f27edc0ec8cf72c4d9f))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.39.13 ([b9ecad2](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/b9ecad24ea1048f3464102c2a2af843e55722b0e))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.39.12 ([a1f97bf](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/a1f97bfb4185cf1411096bae89d0807a588277c9))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.39.11 ([3992361](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/3992361158a7f6cad9a6455bc038a3f40e5313e6))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.39.10 ([45f7cc9](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/45f7cc9761be8c0e9ad22313f96fa53f62981661))

## [3.0.12](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.0.11...v3.0.12) (2026-10-16)

### :repeat: Continuous Integrations

* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.39.9 ([6762b16](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/6762b16abb1249ebac9d669aa2fc6ad2942391e2))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.39.8 ([46dbf3d](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/46dbf3dd700085afdc3b9059ed30114196a8de87))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.39.7 ([8c03ed8](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/8c03ed8d3d79f829f20453303a38d86f356f60bc))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.39.6 ([09c62a8](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/09c62a8fac2460c90d029f956b1593ac882da260))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.39.5 ([12f7359](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/12f73595af392487b245ede8d4fa1633cd8a9289))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.39.4 ([7f1b8da](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/7f1b8daea522624bd2ddae84614e7083bc146eb5))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.39.3 ([1942d20](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/1942d20b1227f5dc0d9f37d5bb0535e716e22a74))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.39.2 ([fe71e08](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/fe71e081353ead99a0f47daae2cbf2b305fac546))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.39.1 ([603e2bd](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/603e2bd7094c6916b1a3bde2a1640e7179981d4c))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.39.0 ([63492aa](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/63492aaf57c1c5d0c0417bb099c68282bedf64d7))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.51 ([f64d4d6](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/f64d4d6556c9640e9038b711b2ba404fb60c5a9d))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.49 ([c4ce084](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/c4ce0841e5f7c10990d45b52df9e91eccd1cccf4))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.48 ([513cf6f](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/513cf6fbd137dcf4c61e2a48996f6ab63d66d133))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.47 ([8359aa9](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/8359aa98a8e13d6c5d21ce6bfa8f7c4659e83acb))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.46 ([5081d6e](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/5081d6ecab63b59cde3516cfa6ba86aa98eab811))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.45 ([78d70ed](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/78d70ed293bdf2ac0226e4cf2db8a6fc49915fb8))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.44 ([69f6e84](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/69f6e84905fcf4e1266a4a8e35a21bafc7b32d1b))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.43 ([fa3ddff](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/fa3ddff1187dc988e401e26833b8bb8e917ef963))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.42 ([a146c9c](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/a146c9cb21df7e7ad64e2994ff0305a5ef05c14b))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.41 ([30d7696](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/30d769662389ff0440b2ad424f9a88bc14bc7066))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.40 ([371fdc8](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/371fdc8a6dbafb299574566f3040a62b9f581aad))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.39 ([e3ab72f](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/e3ab72f571b68f419a9bdf3c7b7f47a1d39f6ba3))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.38 ([f693bbb](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/f693bbb6484fd47b5214762c97c753aea72fdf2a))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.37 ([e97ea77](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/e97ea77c3d0e42de0e68f9357c9aa75046cf5b39))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.36 ([a3958c5](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/a3958c54e1f6a0719390b63b33f27433f018addf))
* **mirror:** publish every major after 1.x ([4f18736](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/4f18736a5de11d9b4acbb04f9fa4a691eb65df10))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.35 ([0b7609a](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/0b7609ac86bc0a7fddecd1991a1490f0c206883d))

### :repeat: Chores

* **repo-templates:** sync ([901fa5a](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/901fa5a0e531a476cdec7f14fdcf59a7c0b8fb80))

## [3.0.11](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.0.10...v3.0.11) (2026-10-13)

### :bug: Fixes

* **deps:** update dependency doctrine/orm to ^3.7.5 ([c09268c](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/c09268c2b0832ba0c0773d19b6f643f51e478e58))

### :repeat: Continuous Integrations

* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.34 ([23176bf](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/23176bfb75695aad287064a67da62b538eb02387))

## [3.0.10](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.0.9...v3.0.10) (2026-10-09)

### :repeat: Continuous Integrations

* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.33 ([4eb2d80](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/4eb2d80b12eb22430dd136071f981a23e02ec600))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.32 ([5598be8](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/5598be8c3bf9dee5a599b51bf04a8236d32539c5))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.31 ([774d90b](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/774d90b2bb534ee9108ecd2d8300361f88faec06))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.30 ([ae593a9](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/ae593a96604d722857e40e3e9cc5f76c207a7b70))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.29 ([b852369](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/b852369d07ca0a662fef9c19304be302d0173250))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.28 ([f088a90](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/f088a904f4e49b3867e310cf46c0a2af79afd9e1))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.27 ([da6551d](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/da6551d66e66296748b35837cc8d93ab49dc6264))

### :repeat: Chores

* **deps:** update dependency phpstan/phpstan to ^2.3.1 ([94923d1](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/94923d108c5dbb8667bf23cf588d8a146dd91453))

## [3.0.9](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.0.8...v3.0.9) (2026-10-07)

### :repeat: Continuous Integrations

* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.26 ([7f31021](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/7f31021b30a77c94480c0d2aae25ea5ceb9cefaf))

### :repeat: Chores

* **deps:** update dependency phpstan/phpstan to ^2.3.0 ([5d35dce](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/5d35dceb1801f85a3d0498812e968e43a5e2d58e))

## [3.0.8](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.0.7...v3.0.8) (2026-10-06)

### :bug: Fixes

* **deps:** update dependency doctrine/orm to ^3.7.4 ([7444511](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/7444511ba14234b1b28bb22126101ec4396d11ef))

### :repeat: Continuous Integrations

* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.25 ([2c3177c](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/2c3177c05077fa04d14a0691b3e2491a0bcc82cd))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.24 ([89b8d57](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/89b8d57f8dcec07b36627aff210a7e3f7cd86f28))

## [3.0.7](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.0.6...v3.0.7) (2026-10-06)

### :repeat: Chores

* **deps:** update dependency phpunit/phpunit to ^11.5.57 ([ffc2426](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/ffc242626ac4baba336e1dadc67a5b5af9fbcfcd))

## [3.0.6](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.0.5...v3.0.6) (2026-10-05)

### :repeat: Continuous Integrations

* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.23 ([52d0548](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/52d05488640919e2a01101702bd71edf515bcfb6))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.22 ([08d90f5](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/08d90f5f28a214ab62f2fa46e4e72dc5c018c272))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.20 ([a6af18e](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/a6af18e40782708cf21054601250b1b42738b88c))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.19 ([8998e1d](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/8998e1df4873e83d8d537f8793c41ee3d643df83))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.18 ([ab1d6fb](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/ab1d6fb15b0229e18425df8173a0703cdd839f24))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.17 ([0e826f8](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/0e826f874cd9e39cdab5809fb796b5426f9457b3))

### :repeat: Chores

* **deps:** update dependency phpstan/phpstan to ^2.2.17 ([e66d371](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/e66d371d412a7473eb130a722794ecc06f752053))

## [3.0.5](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.0.4...v3.0.5) (2026-10-04)

### :repeat: Continuous Integrations

* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.16 ([c312f49](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/c312f49958de6c27f91c726d462cf0567f2f65ed))

### :repeat: Chores

* **repo-templates:** sync ([926fa62](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/926fa620851aa3878c2d399842255f3d65b83414))

## [3.0.4](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.0.3...v3.0.4) (2026-10-04)

### :bug: Fixes

* **deps:** update dependency doctrine/orm to ^3.7.3 ([3b950d4](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/3b950d4c54cbd0dc3e905e671c9d3330b63764d8))

### :repeat: Continuous Integrations

* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.15 ([7bc0d21](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/7bc0d21119c1c0c1a66129fd4fff3c1a75dacb47))

## [3.0.3](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.0.2...v3.0.3) (2026-10-04)

### :bug: Fixes

* **deps:** restore the doctrine/orm floor ^3.6.9 ([3c44edb](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/3c44edbd751551db8cc1fa5b709cb12f237a7865))

## [3.0.2](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.0.1...v3.0.2) (2026-10-04)

### :bug: Fixes

* **deps:** update dependency doctrine/orm to ^3.7.3 ([c1c9033](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/c1c90335d1d2a4060d9209159cc9527c924c2e32))

## [3.0.1](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v3.0.0...v3.0.1) (2026-10-04)

### :bug: Fixes

* **deps:** accept Sylius 2.2.9 again ([6edef77](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/6edef7748e1f4a4ee92649dda9d4e7895682df8d))

### :repeat: Continuous Integrations

* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.14 ([c78ee7f](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/c78ee7fb1efd17884288677386628d02b262ed4a))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.13 ([570e280](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/570e280e2ff93af804cb381fabf8d4db0df31b25))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.12 ([30496d5](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/30496d589594772f59b8a3ec5df492c8bd27ca16))

## [3.0.0](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v2.0.3...v3.0.0) (2026-10-03)

### :boom: BREAKING CHANGES

* a migration is required (new columns, table app_mcp_refresh_token). Browser-based clients on other origins must be listed in cors_allowed_origins. Refresh tokens are on by default.

### :sparkles: Features

* **oauth:** audience binding, split scopes, refresh rotation, rate limits, CORS allow-list ([2d4b30e](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/2d4b30e26186338770b5c8a3e9da2f88427df285))
* **admin:** list and revoke MCP tokens in the Sylius admin ([49dfa3d](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/49dfa3d343f82b082056d77da949dc5b56fad3d4))

### :bug: Fixes

* **admin:** drop the dashboard link from the token page ([109f502](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/109f502f9baed88e44dddcc53f5e4c6db57db9c8))

### :white_check_mark: Tests

* **admin:** cover the menu listener, the overview role and token states ([489e14e](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/489e14e9a97aec1b51c220f113e31652b2b4e04e))

## [2.0.3](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v2.0.2...v2.0.3) (2026-10-03)

### :bug: Fixes

* **deps:** doctrine/orm auf 3.6, Sylius auf 2.3 ([91273e6](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/91273e63b1a7c8248b1b7716d69fa915c530ce40))

### :repeat: Continuous Integrations

* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.11 ([78a16b7](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/78a16b70e298e2763296ae537bfc19151c7cecfb))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.10 ([c4f3d70](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/c4f3d70080396ee3a10774bb42e69447ed7fd919))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.9 ([5ad907c](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/5ad907c6c402bf15cda3f00b5ee604fab8ecb1fb))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.8 ([56deea9](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/56deea9f275ed7367b9ef2bd63afb99367b6616b))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.7 ([8d4f1af](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/8d4f1af9cc58629cd1e749b9988acc5b87366fe5))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.6 ([8ef24c5](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/8ef24c54f1033e914666c9ac10bddb9a2ed66b3b))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.5 ([1f55797](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/1f557970d0cfc425850d0f3cecf937d8bdd4a44f))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.4 ([b64d772](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/b64d772ba89ca684c72b411faf6cc29879655d56))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.3 ([7e0122e](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/7e0122eab9b13029b75e333a6d65733eaa3bf17f))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.2 ([63fd4d2](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/63fd4d20c2cd6b89a5f0aab3d3cb22d32d59ff1d))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.1 ([f9513b2](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/f9513b252e9222ce109e72cda90bf91dc54c1ba7))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.38.0 ([52e27a9](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/52e27a99e115fbb73c33bcaea01b6de367b75523))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.37.0 ([3ff052d](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/3ff052d6b4180bb8de9ed95cfea550603042d959))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.36.68 ([35e9ae5](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/35e9ae53bb09656315728cebfd67c2a3f1b4ffd9))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.36.67 ([8b77645](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/8b77645e1f64d9988a28c12fb5f570b7c0d4bda5))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.36.66 ([f757970](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/f75797058c64ca92e57bbf8e7fa24710971482aa))
* follow composed-default-pipelines on the rolling major tag ([dd327a1](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/dd327a142267eca53bef0c157854be35dc4766e0))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v2.21.27 ([c763cd0](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/c763cd04bb557269b1513a98e7e4c779c032b024))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v2.21.26 ([d443cf5](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/d443cf580ad87af4bc2953a2e100786d341d2d57))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.36.65 ([ef17920](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/ef17920e3a79fd46d9718350a8625a6043939997))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v2.21.25 ([5b08b4b](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/5b08b4bde746aa48d4ed382727d345adb95685aa))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v2.21.23 ([e9e215d](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/e9e215dafc569a6c11257040efad90ea1a7285c8))
* **deps:** update ci components ([c984920](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/c984920219fac90f00a47ebf0396a5f65edcf693))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v2.21.20 ([8f366c6](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/8f366c678abb001bf7292d26be19d1292780369a))
* **deps:** update ci components ([e6571c9](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/e6571c9dbe64413cd606c15b08ae0ca833b174a8))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v2.21.18 ([1f5f522](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/1f5f52203f3fe180da2d62fa1fccb6ca3fa9b0df))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v2.21.17 ([7472981](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/7472981268c45bac9c46a8d62833603e9dd7e7d6))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v2.21.16 ([cbcb024](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/cbcb02495294dfa884c7676b2beed6ac13142817))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v2.21.12 ([b5e6754](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/b5e67547126a91d61c5ede8aa513c5ceb32db63b))

### :repeat: Chores

* **reuse:** renovate.json in die Lizenz-Annotation aufnehmen ([c2c1709](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/c2c1709a5ec3b986c97ac9d0535cf029e5c3d12b))
* **deps:** update dependency devops/ci-cd-components/lint-tools to v1.36.61 ([59e57e3](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/59e57e35ea43ecf297895d0f811cee554d24eb58))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v2.21.10 ([bd7b6b6](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/bd7b6b673d1881e5d87e7e1a261924e64fba2c05))

## [2.0.2](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v2.0.1...v2.0.2) (2026-09-29)

### :repeat: Chores

* **repo-templates:** sync ([e3421c2](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/e3421c2d0e9775746eeb294c976d0afc3bb95a2e))

## [2.0.1](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v2.0.0...v2.0.1) (2026-09-28)

### :bug: Fixes

* **deps:** update dependency symfony/translation-contracts to ^3.7.1 ([11a3aa8](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/11a3aa84d5e0fe403bd4d3d3e5d92f705aa57a81))

### :repeat: Continuous Integrations

* mirror releases to GitHub and notify Packagist ([2aff0e6](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/2aff0e6d2dbd8d7ec8026b7016d99f0822b556ab))

## [2.0.0](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.31...v2.0.0) (2026-09-28)

### :boom: BREAKING CHANGES

* with the default allowed_redirect_uris of [] every client registration is refused, loopback included, and clients registered under 1.x cannot authorise until their redirect URI is listed. OAuth access tokens now expire after access_token_ttl seconds (default one hour) instead of 90 days, with no refresh token. CLI tokens expire after 90 days unless created with --no-expiry. The consent screen renders @KohSyliusMcpOAuth/oauth/authorize.html.twig instead of the application's mcp/oauth/authorize.html.twig. OAuthServer::TOKEN_TTL_DAYS is removed. See "Upgrading to 2.0" in the README.

### :sparkles: Features

* enforce redirect allow-list, token lifetimes and ship the consent screen ([979aae1](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/979aae168085d045159dea6017d618e5e7a2e888))

## [1.2.31](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.30...v1.2.31) (2026-09-28)

### :memo: Documentation

* link the family threat model from the README ([1c7677c](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/1c7677c098cd4ffbcf1c8c632a7b55dbc963fd6b))
* point project metadata and contribution paths at GitHub ([28a4959](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/28a49592139850baf0f1af703307a926ad56bbb3))

### :repeat: Chores

* **reuse:** cover the template-synced .mise.toml and signing key ([8779f8e](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/8779f8e6fbf2f489989300ddaad8eaf61a03675a))
* **license:** name the copyright holder with a contact address ([f8b6f16](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/f8b6f164b03a7a849e0e31337c47528ec6c3fbaa))

## [1.2.30](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.29...v1.2.30) (2026-09-26)

### :repeat: Chores

* **deps:** update dependency phpstan/phpstan to ^2.2.16 ([2d1d4de](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/2d1d4debc4d42a3f9a14ccd49ff650de8b4b6ae0))

## [1.2.29](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.28...v1.2.29) (2026-09-26)

### :bug: Fixes

* **deps:** update dependency php to ^8.5.11 ([73ad2aa](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/73ad2aa8fc25c4ed5470f5d1be41ea6ae2353698))

## [1.2.28](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.27...v1.2.28) (2026-09-24)

### :repeat: Chores

* **deps:** update dependency phpstan/phpstan to ^2.2.15 ([bafb7d0](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/bafb7d0f09df4f5bad38cd3b2adf036dfa3dce9d))

## [1.2.27](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.26...v1.2.27) (2026-09-24)

### :bug: Fixes

* **deps:** update dependency doctrine/orm to ^3.7.2 ([bda4ea3](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/bda4ea3b509adf6563427c83964fc32d164fc150))

## [1.2.26](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.25...v1.2.26) (2026-09-15)

### :bug: Fixes

* **deps:** update dependency doctrine/orm to ^3.7.1 ([8da8857](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/8da88570edbe82160792048d63f2dd4b240080b8))

## [1.2.25](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.24...v1.2.25) (2026-09-14)

### :bug: Fixes

* **docs:** Markdown-Hygiene fuer lint:markdown ([94e2709](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/94e270912ce5b494d5202cc7cf0111b86661b9c6))

## [1.2.24](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.23...v1.2.24) (2026-09-13)

### :repeat: Continuous Integrations

* release with yasrt ([f978f32](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/f978f321aebbce081c1b5ae9dcfb5c5c6ce001cc))

### :repeat: Chores

* **deps:** update dependency phpstan/phpstan to ^2.2.14 ([ad75bbd](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/ad75bbd77278cb6f34caea525e5effca086e1658))

## [1.2.23](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.22...v1.2.23) (2026-09-10)

### :bug: Fixes

* **deps:** update dependency doctrine/doctrine-bundle to ^2.19.1 ([b28383e](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/b28383e72a14dd877f8447505a99be2481830606))

## [1.2.22](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.21...v1.2.22) (2026-09-08)

### :bug: Fixes

* **deps:** update dependency doctrine/orm to ^3.7.0 ([ba8a0e4](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/ba8a0e46ac722b5f06fbcfae38dbc700786b01e4))

### :repeat: Chores

* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v2 ([0c8d35b](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/0c8d35b752e2a8e687d826cabb522c22a30daf9b))

## [1.2.21](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.20...v1.2.21) (2026-09-04)

### :repeat: Chores

* **deps:** update dependency phpstan/phpstan to ^2.2.13 ([817d436](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/817d436822bf104b0f0a4edc6dca055eeaea8015))

## [1.2.20](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.19...v1.2.20) (2026-09-03)

### :bug: Fixes

* **deps:** update dependency sylius/sylius to ^2.2.9 ([6fc042a](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/6fc042a816e6faffe1a9442f4ce0671dcba83b20))

## [1.2.19](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.18...v1.2.19) (2026-09-02)

### :repeat: Chores

* **repo-templates:** sync ([40aa2d6](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/40aa2d6fab306711b5641928618ec6de0bf96f6a))

## [1.2.18](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.17...v1.2.18) (2026-09-02)

### :bug: Fixes

* **deps:** update dependency php to ^8.5.10 ([70512a3](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/70512a31a8e6c272a8f4f33ea62dd8c0be67fdc8))

## [1.2.17](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.16...v1.2.17) (2026-09-01)

### :repeat: Chores

* **deps:** update dependency phpstan/phpstan to ^2.2.12 ([863be16](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/863be16894180dad7945cbf77685fb1f511ce5a4))

## [1.2.16](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.15...v1.2.16) (2026-09-01)

### :repeat: Chores

* **deps:** update dependency phpstan/phpstan to ^2.2.11 ([4220cc4](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/4220cc42356938645360f7b46e78245f00402e16))

## [1.2.15](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.14...v1.2.15) (2026-08-31)

### :repeat: Chores

* **deps:** update dependency phpstan/phpstan to ^2.2.10 ([b455223](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/b455223b63076b03a5e0b23d1a1a7970d40528a5))

## [1.2.14](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.13...v1.2.14) (2026-08-23)

### :repeat: Chores

* **deps:** update dependency phpstan/phpstan to ^2.2.9 ([d9c8986](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/d9c89864419b66c762091eb7d7f85328ef7389fd))

## [1.2.13](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.12...v1.2.13) (2026-08-22)

### :white_check_mark: Tests

* kill 63 mutation-testing survivors on the OAuth authorization path ([b118706](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/b118706ca322073977b62744948282d616ca33bf))

### :repeat: Chores

* **repo-templates:** sync ([3f078ad](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/3f078ad960a89722c2fd206d019d86eda8239181))

## [1.2.12](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.11...v1.2.12) (2026-08-15)

### :repeat: Chores

* **ci:** enrol the Renovate bot's signing key ([e18975d](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/e18975daba6f6348c37a6863b60a44a0160e07e4))

## [1.2.11](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.10...v1.2.11) (2026-08-14)

### :bug: Fixes

* **entity:** declare the indexes the migrations actually created ([060fb82](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/060fb82f21d1a1d66673a0b52262888b5b7dde0d))

## [1.2.10](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.9...v1.2.10) (2026-08-14)

### :bug: Fixes

* allow the infection extension installer plugin ([9893143](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/98931431f3f004ad2c1e833aa7cc5a1ea9a00ec6))

## [1.2.9](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.8...v1.2.9) (2026-08-13)

### :bug: Fixes

* **deps:** update dependency sylius/sylius to ^2.2.8 ([ce5e18a](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/ce5e18a2525aa39e7994f02e7b6a15c7345ceb37))

### :repeat: Chores

* **deps:** update dependency phpunit/phpunit to ^11.5.56 ([e02b262](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/e02b262ca1cd7401c56b066a6c512d55405f743a))

## [1.2.8](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.7...v1.2.8) (2026-08-12)

### :bug: Fixes

* **deps:** update dependency doctrine/orm to ^3.6.8 ([3c1bff5](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/3c1bff51111960598447f53345de23a9908cebe3))

## [1.2.7](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.6...v1.2.7) (2026-08-12)

### :bug: Fixes

* **deps:** update dependency doctrine/doctrine-bundle to ^2.19.0 ([435b7eb](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/435b7eb8e1574d9aee710b5cf11c33092e50a31f))
* **deps:** update dependency php to ^8.5.9 ([3c7109c](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/3c7109c4ae5a904bce5b6ef051aa46e9737e3069))
* **deps:** update dependency psr/log to ^3.0.2 ([dedef00](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/dedef005de788e1c58e7149e693af446d67d53b9))

## [1.2.6](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.5...v1.2.6) (2026-08-12)

### :repeat: Chores

* **deps:** update phpstan packages ([13813e3](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/13813e3a038bf101ecbb9014ea47a037cdf9af92))

## [1.2.5](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.4...v1.2.5) (2026-08-12)

### :bug: Fixes

* **deps:** require the Symfony security components the authenticator is built on ([0034f08](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/0034f08335721d58f19d8090b7c17b690ff01254))
* **deps:** update dependency sylius/sylius to ^2.0.18 [security] ([d597b19](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/d597b1962e96a2e830ff38d1867a71c70849a23c))

### :white_check_mark: Tests

* **oauth:** cover the authorization-code exchange ([183e297](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/183e29784b0382ef17025fd3be757207f139a8fe))
* **oauth:** cover the consent flow on the authorization endpoint ([7d1751d](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/7d1751d9a06d6ef0557cd605f4565a5ffd1749c0))
* **oauth:** cover the token, registration and revocation endpoints ([ac05de7](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/ac05de7e43193481b5a60eaabdccfc290f48cda2))
* **security:** cover MCP token issuance and bearer authentication ([0ba7bc5](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/0ba7bc5c1b2413fc17094d194030affeb582fa98))

### :repeat: Continuous Integrations

* follow the composed pipeline on [@1](https://git.ole-hartwig.eu/1) instead of an exact pin ([8e17d68](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/8e17d68f0e792e33612bb0d5b59945fa9ae8b663))

### :repeat: Chores

* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.36.12 ([5471278](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/5471278a054ed51679552658345948b2e1afd44e))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.36.5 ([98f4954](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/98f4954eee6e788c98947d6c9641a16180a4361c))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.36.6 ([073910e](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/073910eb43179a736812f1b9be1ce8fc55da9a8b))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.36.8 ([eb56c5c](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/eb56c5c44e0f3e1a83ecd716e0ff49a1847ae9ed))
* **deps:** update dependency phpunit/phpunit to ^11.5.50 [security] ([3232c4d](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/3232c4dfa96fb6ac250ab50ef415a90fe08732ab))

## [1.2.4](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.3...v1.2.4) (2026-08-03)

### :repeat: Chores

* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.32.5 ([cc8e19a](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/cc8e19a4d8687c4a471dde122a041be21e2cfade))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.32.6 ([abfadac](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/abfadacf0a0bf2c605e753150540918f9af4f3c2))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.32.7 ([b1e2f75](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/b1e2f75c20b321b43bead1fa406a9949fe53ca61))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.33.0 ([14fbbb3](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/14fbbb31ecefa94dd0bd1e7d58c3e0d4862baa26))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.34.0 ([29a5596](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/29a55969b094001700ac496ba2bb484fde46f898))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.34.1 ([5ce6b60](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/5ce6b60983cab05302eac233c832c5e75fad599a))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.34.2 ([a0fc6e0](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/a0fc6e042d7c15520874754a3e557a03f193117d))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.35.0 ([805728a](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/805728a82fa1a948940d5b0cfdfd41c46fc4327c))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.35.1 ([3950753](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/395075355668d50cc03f90b5085cfc735bf61b08))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.35.2 ([930a1c4](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/930a1c4be6d35e7b7d2b38ad19c2fa8c7b29e143))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.36.2 ([9d3ec54](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/9d3ec547849f8e350a3050a5e796967168fb02df))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.36.4 ([5c1c44e](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/5c1c44ee83282f83f64bf0ef64674a9b567eadf2))
* **security:** Templates auf devops/repo-templates abgleichen ([31699cc](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/31699cc1bb0037f9d7c339f64a9f4d67aa9e6bfe))

## [1.2.3](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.2...v1.2.3) (2026-08-01)

### :bug: Fixes

* **phpstan:** record that a requested scope of "0" is dropped, not refused ([f72ab16](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/f72ab16b39c5706089bab96cfdc1504974d78e0e))

## [1.2.2](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.1...v1.2.2) (2026-08-01)

### :bug: Fixes

* **phpstan:** resolve 8 of 9 level-8 findings without suppressions ([8bce4ca](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/8bce4caad2a7f4e6a80781a34c63922ad9e0640f))

### :zap: Refactor

* **phpstan:** use the shared level-8 standard ([f46b82e](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/f46b82eb8b861aa14f4b1ff34cdf08227728a6c3))

### :repeat: Chores

* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.32.2 ([14232de](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/14232de13df2536b1c5786c350e05e7f086bc4b9))

## [1.2.1](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.2.0...v1.2.1) (2026-08-01)

### :repeat: Chores

* **ci:** declare PHP 8.5 in .mise.toml instead of inferring it ([eb9c341](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/eb9c341959ed2cc66cac814cfea6230bcbb75e2f))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.26.10 ([4f32922](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/4f32922f389667d1d268b0db1b6ee6663f5361be))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.26.11 ([244a676](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/244a676ba12c8617c42bf6bcdbdd7345ab2d8fb8))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.26.12 ([9a996a7](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/9a996a7b5a0f5dfe032447bcf6b18c6baaaa7fc5))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.26.13 ([61ddd4f](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/61ddd4f98f1a9b50b2f8c076f585cc5e8669b8ca))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.26.15 ([816e30f](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/816e30f961c7d54f3b71dc77d02c18bc6e9f38d9))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.26.16 ([5060d2a](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/5060d2ad0af64549020f17f4c545acf81adb54b9))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.26.17 ([6faa02f](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/6faa02f4a9375496aec842b6d0b8f4f99556ce6c))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.26.18 ([9b2dc37](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/9b2dc37d132cb9ee46adc5172ab90305fd97ad49))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.26.19 ([87fdc86](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/87fdc86c050b9e3d3e792dd4f38d1baffb52a6c7))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.26.20 ([dbc111b](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/dbc111b3c2a6df5a11ec6da30a1452f359edbe4a))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.26.21 ([ff7b572](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/ff7b5723be2519148a940538b7c5c1dc8c8837b1))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.26.22 ([d107a56](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/d107a56097c45a7da08e55eed258d834d36cdef7))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.26.5 ([9012841](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/90128415c3ca6703e05d95d1d97d1a976112970c))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.26.6 ([c7af2ff](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/c7af2ff211041114021383b4cb3341e8f2de0393))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.26.8 ([b32cd8e](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/b32cd8ea5730cb777aa30bc5d8dda62d02f52895))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.26.9 ([9af544e](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/9af544efc0fe6565528e03018d55df331aa12c04))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.27.0 ([3beac7b](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/3beac7b987cd8beb14490b412a3082e63edf971e))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.27.1 ([2ae5fb6](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/2ae5fb645b63ce57f5e9a890c493f8a117e23a7c))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.27.10 ([50eeba1](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/50eeba19f728d6b29067740e355191f5c6be5483))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.27.11 ([09bbad4](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/09bbad4758eec4444706b3bc4e21c385d744b950))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.27.12 ([38fcb7c](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/38fcb7caac3fb4055454db38201257dbd1a97194))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.27.13 ([011c7ff](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/011c7ff95b101c7541756218bfe2fafcd929fb97))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.27.14 ([d3b966e](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/d3b966e92312426cf464056324cbeea282993dd9))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.27.15 ([6b8b8c1](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/6b8b8c1fba3db0b0747ef59c5766630546773042))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.27.17 ([8d1291a](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/8d1291a4bec1e1487d93e5330b93e2977eea99de))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.27.18 ([1ff3034](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/1ff3034bc0d6408e857e10bbfc2a191d597181f4))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.27.19 ([ca31e4d](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/ca31e4df5f6f1b77601f965d6d017ca00459ba09))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.27.2 ([69830c3](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/69830c32ebeef4b043c35ecd3bbea78ae03ea8e2))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.27.20 ([c760664](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/c76066469a5da86a8bfde4f202e4058e3f9dd259))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.27.21 ([0b6ffaa](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/0b6ffaaa5dc4b7a1ccddcf2f4db662489352beb8))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.27.22 ([3c1c119](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/3c1c119ddd3a4e91f71ee67bcb4412fca77b1f27))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.27.23 ([307ac92](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/307ac92b740fe98449cae67b7b75afbb71c63fed))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.27.24 ([84ceea4](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/84ceea46fb39cc783e6f2d8e6b3489112471d067))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.27.4 ([b79a082](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/b79a082fee4a9e0d51ee2dab46cec54f537e3853))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.27.5 ([9fd47c5](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/9fd47c5a6bb4c6f19b7d5aeee5255cf5116f3b66))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.27.6 ([bca84bc](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/bca84bca856cdb38d292f1810f59df778616ab5c))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.27.7 ([c9103b2](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/c9103b27419af5aa611c6f280ba400c7a983297f))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.27.8 ([92a007d](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/92a007daa692a42021eb488ec1df149d7e43ce02))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.27.9 ([ad06a15](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/ad06a152f2644e09d6b9885f5e891149445044fb))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.28.0 ([9ce94c0](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/9ce94c0ed6051e431e3f49b9629bed87bb0ca021))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.28.2 ([9982453](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/9982453a033feb191679d14415a721e534fec532))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.28.3 ([3fb04e0](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/3fb04e05f96b1e7aef81396087155a510605db8d))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.28.4 ([ea9ed6d](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/ea9ed6d80a3ed8d75ba06858f2fcb6f26dd0c9fc))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.28.6 ([a55cb22](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/a55cb220f6ec4163b06406a71b34274594dfa310))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.29.0 ([5e9bb96](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/5e9bb968731701c30268e373839eb71e69a0e20c))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.29.2 ([d56a852](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/d56a852ae7c08ae7c0f0d66ee9e49634b1e8de76))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.30.0 ([a960dd5](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/a960dd5affdc21e05f7f9aa73443dae5f0c6a676))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.30.2 ([0bd7a57](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/0bd7a5719223bc86b253f10cdbe7fd4250fe8bdd))

## [1.2.0](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.1.1...v1.2.0) (2026-07-28)

### :sparkles: Features

* log an authorization code redeemed twice ([081643e](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/081643e34f0acc8b7bf07727b37a9f2acef9c85d))

## [1.1.1](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.1.0...v1.1.1) (2026-07-28)

### :bug: Fixes

* restrict redirect_uri schemes and burn authorization codes atomically ([10e33fe](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/10e33fe844efc18a2390820e7f4dd302eb8ed595))

### :repeat: Chores

* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.26.0 ([c205e74](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/c205e747e75d7f43fcb03bf369abd20a0f1a77af))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.26.1 ([212bfe2](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/212bfe28a3031fbbfa71ac036b2b6009579207b4))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.26.3 ([c2d0061](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/c2d0061929eab91113c22f8a0f16891fd6dc68f7))

## [1.1.0](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/compare/v1.0.0...v1.1.0) (2026-07-28)

### :sparkles: Features

* add REUSE-compliant licensing metadata and contributor docs ([79cc4ee](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/79cc4eed5a1ef425382483b3c86964598deeb13d))

### :repeat: Chores

* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.24.2 ([7c78de0](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/7c78de09c556b2313d446d053337783f4d0d18df))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.25.0 ([4ec92e9](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/4ec92e96a80aac78aa5df110890c3ed9ca11c716))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.25.1 ([2ce9451](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/2ce94512713caa227bd52d25752b0f61461038cf))

## 1.0.0 (2026-07-28)

### :sparkles: Features

* extract the MCP OAuth 2.1 server into a bundle ([a8affc8](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/a8affc8c43ff2b54492326f07b416ee16b506372))

### :white_check_mark: Tests

* cover the endpoint and catalog announcements ([9e8a941](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/9e8a941ffd3a89cfdd57c200157d5c4e2340bb21))

### :repeat: Chores

* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.24.0 ([08f8ab0](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/08f8ab091bd4c75595e004132d6b3cc0fa766292))
* **deps:** update dependency devops/ci-cd-components/composed-default-pipelines to v1.24.1 ([26baec2](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/26baec2928a64fcaa692487b6c30c306d6babb61))
* scaffold the repository ([c958ace](https://git.ole-hartwig.eu/ai-ready-platform/platform/sylius-mcp-oauth/commit/c958ace22609603bfc54ab602217e466b5be40c4))

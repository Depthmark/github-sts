# Changelog

## [0.3.0](https://github.com/Depthmark/github-sts/compare/v0.2.4...v0.3.0) (2026-12-31)


### ⚠ BREAKING CHANGES

* refuse a non-https OIDC issuer ([#187](https://github.com/Depthmark/github-sts/issues/187))
* refuse a second pod with the in-memory replay store ([#185](https://github.com/Depthmark/github-sts/issues/185))

### 🐛 Bug Fixes

* accept only plain YAML in a trust policy ([#189](https://github.com/Depthmark/github-sts/issues/189)) ([772481b](https://github.com/Depthmark/github-sts/commit/772481bd4833c964bc81d3120424395cc81bfb22))
* refuse a non-https OIDC issuer ([#187](https://github.com/Depthmark/github-sts/issues/187)) ([4c0afc7](https://github.com/Depthmark/github-sts/commit/4c0afc728ea4b3fb70c31ac2f892af3bcdc59706))
* refuse a second pod with the in-memory replay store ([#185](https://github.com/Depthmark/github-sts/issues/185)) ([7f1d02a](https://github.com/Depthmark/github-sts/commit/7f1d02a787158571a9fc4e9ceec52093ae46f8b1))


### 📦 Dependencies

* **deps:** bump github.com/depthmark/go-ghkit from 0.2.2 to 0.3.1 in the golang-dependencies group ([#188](https://github.com/Depthmark/github-sts/issues/188)) ([143192b](https://github.com/Depthmark/github-sts/commit/143192bd28ec3718fb111042b08bb275f7ef6471))

## [0.2.4](https://github.com/Depthmark/github-sts/compare/v0.2.3...v0.2.4) (2026-12-28)


### 🐛 Bug Fixes

* keep unverified issuers, scopes and identities out of metric labels ([#177](https://github.com/Depthmark/github-sts/issues/177)) ([ed599c5](https://github.com/Depthmark/github-sts/commit/ed599c526ee727cbf3f5242f2435d657c01cb342))
* refuse an oversized trust policy before decoding it ([#180](https://github.com/Depthmark/github-sts/issues/180)) ([49cca81](https://github.com/Depthmark/github-sts/commit/49cca81d2e445c8d71e8f37638ce3be5a5b72d56))

## [0.2.3](https://github.com/Depthmark/github-sts/compare/v0.2.2...v0.2.3) (2026-12-25)


### ✨ Features

* add the helm chart ([#174](https://github.com/Depthmark/github-sts/issues/174)) ([f01d520](https://github.com/Depthmark/github-sts/commit/f01d5206c8fe949bb97b97fdf36e48e38dfbdba1))


### 🐛 Bug Fixes

* end an exchange before the server drops its connection ([#173](https://github.com/Depthmark/github-sts/issues/173)) ([696eccc](https://github.com/Depthmark/github-sts/commit/696eccc0d76727d5af9b6e7229d6154f5e592538))
* refuse the exchange when a bundle rule fails or runs too long ([#172](https://github.com/Depthmark/github-sts/issues/172)) ([f510935](https://github.com/Depthmark/github-sts/commit/f51093594c0df2799880232d904b029eb70627b6))

## [0.2.2](https://github.com/Depthmark/github-sts/compare/v0.2.1...v0.2.2) (2026-12-24)


### 🐛 Bug Fixes

* attach the archives before a release is published ([#166](https://github.com/Depthmark/github-sts/issues/166)) ([500e94e](https://github.com/Depthmark/github-sts/commit/500e94e3d33a723e6ebee2c49b441f3d0bdc79d9))
* judge each caller's own spelling of a shared target ([#170](https://github.com/Depthmark/github-sts/issues/170)) ([dd1ea63](https://github.com/Depthmark/github-sts/commit/dd1ea63d4c1e0ef37f32f3a8c5c3e5b63569c58f))
* use up an OIDC token on a final refusal ([#171](https://github.com/Depthmark/github-sts/issues/171)) ([f7e1364](https://github.com/Depthmark/github-sts/commit/f7e1364e99d69f49da3a3a945b32904f464d40e6))

## [0.2.1](https://github.com/Depthmark/github-sts/compare/v0.2.0...v0.2.1) (2026-12-24)


### 🐛 Bug Fixes

* bound the size of the patterns in a trust policy ([#165](https://github.com/Depthmark/github-sts/issues/165)) ([4eaacf2](https://github.com/Depthmark/github-sts/commit/4eaacf2dc365394f2112d8cbaf948f6d969c9da8))
* build with Go 1.27.5 ([#163](https://github.com/Depthmark/github-sts/issues/163)) ([bcaa07f](https://github.com/Depthmark/github-sts/commit/bcaa07f029501a10d390d9c310fb0ceeb906ab51))
* keep a bundle loaded when one of its exceptions expires ([#164](https://github.com/Depthmark/github-sts/issues/164)) ([3538c20](https://github.com/Depthmark/github-sts/commit/3538c201081aa199795a93863dd5b88d1e351716))
* refuse relative path segments in identity ([#161](https://github.com/Depthmark/github-sts/issues/161)) ([4ee5744](https://github.com/Depthmark/github-sts/commit/4ee574433c293ffe6d1db95bc202b3be300d9d98))

## [0.2.0](https://github.com/Depthmark/github-sts/compare/v0.1.4...v0.2.0) (2026-12-24)


### ⚠ BREAKING CHANGES

* call GitHub as the App through go-ghkit ([#148](https://github.com/Depthmark/github-sts/issues/148))

### refactor

* call GitHub as the App through go-ghkit ([#148](https://github.com/Depthmark/github-sts/issues/148)) ([f548c73](https://github.com/Depthmark/github-sts/commit/f548c737d85e3206f1e2779b70e67cc61da89063))


### ✨ Features

* return error help in English or French through Accept-Language ([#138](https://github.com/Depthmark/github-sts/issues/138)) ([08ca6ae](https://github.com/Depthmark/github-sts/commit/08ca6ae4226ad74099518d6f7c205e6f845e19c2))
* sign App JWTs with Vault Transit ([#160](https://github.com/Depthmark/github-sts/issues/160)) ([245f745](https://github.com/Depthmark/github-sts/commit/245f745d6d23f13eec7627a8dbeba50f39ac7941))


### 🐛 Bug Fixes

* answer refused methods with the documented JSON 405 ([#140](https://github.com/Depthmark/github-sts/issues/140)) ([c8730ca](https://github.com/Depthmark/github-sts/commit/c8730ca9b61043e559b5adb23c4e1d107c1963b4))
* bound caller-chosen methods and paths in metrics, traces and logs ([#144](https://github.com/Depthmark/github-sts/issues/144)) ([36580a4](https://github.com/Depthmark/github-sts/commit/36580a4b0bb22839123fbde39935be3181b61491))
* start with tracing enabled after the OpenTelemetry update ([#154](https://github.com/Depthmark/github-sts/issues/154)) ([11b7582](https://github.com/Depthmark/github-sts/commit/11b758220f3e5ca209e27348e1b4e9348d16db2a))


### 📦 Dependencies

* **deps:** bump chainguard/go from `0a7699f` to `75b3567` in the docker-dependencies group ([#147](https://github.com/Depthmark/github-sts/issues/147)) ([dd110cb](https://github.com/Depthmark/github-sts/commit/dd110cb8c3239b77c7c64fb252d1ba214c882788))
* **deps:** bump github/codeql-action/upload-sarif from 4.39.4 to 4.39.5 in the github-actions-dependencies group ([#145](https://github.com/Depthmark/github-sts/issues/145)) ([8cc6c2d](https://github.com/Depthmark/github-sts/commit/8cc6c2d51ec3de88d615cb2187eda2bbde8faf58))
* **deps:** bump the docker-dependencies group across 1 directory with 2 updates ([#149](https://github.com/Depthmark/github-sts/issues/149)) ([bf4dd4f](https://github.com/Depthmark/github-sts/commit/bf4dd4fed447ff86513aa0315a844a047490b583))
* **deps:** bump the docker-dependencies group with 2 updates ([#141](https://github.com/Depthmark/github-sts/issues/141)) ([ebfc6f0](https://github.com/Depthmark/github-sts/commit/ebfc6f0a7e3623ed629835239182077c88fc5b85))
* **deps:** bump the github-actions-dependencies group across 1 directory with 7 updates ([#153](https://github.com/Depthmark/github-sts/issues/153)) ([9877859](https://github.com/Depthmark/github-sts/commit/98778592c917dd88b497b532fef4ec1a401204c9))
* **deps:** bump the github-actions-dependencies group with 5 updates ([#143](https://github.com/Depthmark/github-sts/issues/143)) ([68cf900](https://github.com/Depthmark/github-sts/commit/68cf9004363e65927e72679299b551493bc0cfc4))
* **deps:** bump the github-actions-dependencies group with 5 updates ([#159](https://github.com/Depthmark/github-sts/issues/159)) ([8cde7e5](https://github.com/Depthmark/github-sts/commit/8cde7e5678b7309d1dee115b85fc66025b69144a))
* **deps:** bump the golang-dependencies group across 1 directory with 3 updates ([#146](https://github.com/Depthmark/github-sts/issues/146)) ([ea2c37d](https://github.com/Depthmark/github-sts/commit/ea2c37dc5c6f86365be868d0c97edd793c6f3566))
* **deps:** bump the golang-dependencies group across 1 directory with 5 updates ([#158](https://github.com/Depthmark/github-sts/issues/158)) ([57cdacc](https://github.com/Depthmark/github-sts/commit/57cdaccc496c1aef38bd6d4fd78a640bf21d2464))
* **deps:** bump the golang-dependencies group with 3 updates ([#142](https://github.com/Depthmark/github-sts/issues/142)) ([2559a7e](https://github.com/Depthmark/github-sts/commit/2559a7e19d554868cdc6686bd2916b546045df1e))
* **deps:** bump the golang-dependencies group with 8 updates ([#150](https://github.com/Depthmark/github-sts/issues/150)) ([e9abedc](https://github.com/Depthmark/github-sts/commit/e9abedc087faa006548d673e8fd4f2a09629f017))

## [0.1.4](https://github.com/Depthmark/github-sts/compare/v0.1.3...v0.1.4) (2026-11-21)


### ✨ Features

* **client:** include code and trace_id in exchange errors ([#136](https://github.com/Depthmark/github-sts/issues/136)) ([c16c3c0](https://github.com/Depthmark/github-sts/commit/c16c3c042299de41307f6b2ddd25bb284bc4f2a6))
* send Retry-After on GitHub rate limits and 5xx ([#137](https://github.com/Depthmark/github-sts/issues/137)) ([0161ef6](https://github.com/Depthmark/github-sts/commit/0161ef607e03fc4e21d05942ee4464c75f782eb1))


### 🐛 Bug Fixes

* return 503 oidc_unavailable when issuer keys cannot be fetched ([#134](https://github.com/Depthmark/github-sts/issues/134)) ([86ceb51](https://github.com/Depthmark/github-sts/commit/86ceb515bb7286ed62dd5733ad5da95faca3eda0))
* say when the org policy repository is missing from the GitHub App installation ([#135](https://github.com/Depthmark/github-sts/issues/135)) ([87923d6](https://github.com/Depthmark/github-sts/commit/87923d6e979b95ff9250d4519ac141bfb034ae28))
* say which repository the GitHub App installation cannot access ([#133](https://github.com/Depthmark/github-sts/issues/133)) ([99daa89](https://github.com/Depthmark/github-sts/commit/99daa89876c66a131ed638164eb3e326dee26ff1))


### 📦 Dependencies

* **deps:** bump chainguard/go from `5755728` to `163bd55` in the docker-dependencies group ([#131](https://github.com/Depthmark/github-sts/issues/131)) ([187e505](https://github.com/Depthmark/github-sts/commit/187e505cb4436c9f4cf3fec9bba734d240116a22))
* **deps:** bump github.com/open-policy-agent/opa from 1.22.2 to 1.22.4 in the golang-dependencies group ([#132](https://github.com/Depthmark/github-sts/issues/132)) ([2fcf69b](https://github.com/Depthmark/github-sts/commit/2fcf69be767f8de6f0490856e2f991c93c3e4eaf))
* **deps:** bump the docker-dependencies group with 2 updates ([#125](https://github.com/Depthmark/github-sts/issues/125)) ([9efb54e](https://github.com/Depthmark/github-sts/commit/9efb54eba94540a0c2fd7e99cdccd0f6c3da9f81))
* **deps:** bump the github-actions-dependencies group across 1 directory with 3 updates ([#129](https://github.com/Depthmark/github-sts/issues/129)) ([ea72466](https://github.com/Depthmark/github-sts/commit/ea724667a281bd7ce687d270c1c7b209f296604e))
* **deps:** bump the golang-dependencies group across 1 directory with 4 updates ([#128](https://github.com/Depthmark/github-sts/issues/128)) ([ae24379](https://github.com/Depthmark/github-sts/commit/ae2437989126dfb20a8d8fb58847abcd195d4de0))

## [0.1.3](https://github.com/Depthmark/github-sts/compare/v0.1.2...v0.1.3) (2026-11-03)


### ✨ Features

* accept GitHub.com enterprise issuers ([#124](https://github.com/Depthmark/github-sts/issues/124)) ([28350a6](https://github.com/Depthmark/github-sts/commit/28350a6719a4677b700dced501e273681c966477))
* add a skill for github-sts admin to create bundle ([#108](https://github.com/Depthmark/github-sts/issues/108)) ([bf9330b](https://github.com/Depthmark/github-sts/commit/bf9330b47de12782c26bb20ba7eccbf001faa797))
* add a skill to help user create an identity and consume the ser… ([#107](https://github.com/Depthmark/github-sts/issues/107)) ([fd80f69](https://github.com/Depthmark/github-sts/commit/fd80f6936dd75e2731b6e36bd6ee55381d30f95c))
* sign App JWTs with a key held in Azure Key Vault ([#121](https://github.com/Depthmark/github-sts/issues/121)) ([f2192f5](https://github.com/Depthmark/github-sts/commit/f2192f5ad24dbf7f805b71be22bf7bd0ae27fc30))


### 📦 Dependencies

* **deps:** bump github.com/sigstore/sigstore from 1.11.0 to 1.11.1 in the golang-dependencies group ([#115](https://github.com/Depthmark/github-sts/issues/115)) ([e3bf50a](https://github.com/Depthmark/github-sts/commit/e3bf50a93e41bef9a37434280b28225b93ab3aa6))
* **deps:** bump github/codeql-action/upload-sarif from 4.38.3 to 4.39.0 in the github-actions-dependencies group ([#116](https://github.com/Depthmark/github-sts/issues/116)) ([291cae4](https://github.com/Depthmark/github-sts/commit/291cae4e8d70615c7813102edf0cde67980e60b3))
* **deps:** bump the docker-dependencies group with 2 updates ([#101](https://github.com/Depthmark/github-sts/issues/101)) ([28eb6a0](https://github.com/Depthmark/github-sts/commit/28eb6a0ab5108b102e0540417037b7b12324f9d3))
* **deps:** bump the docker-dependencies group with 2 updates ([#110](https://github.com/Depthmark/github-sts/issues/110)) ([fe0fcc3](https://github.com/Depthmark/github-sts/commit/fe0fcc31d2be00721e99b3fbf856585697f66531))
* **deps:** bump the docker-dependencies group with 2 updates ([#114](https://github.com/Depthmark/github-sts/issues/114)) ([ece0246](https://github.com/Depthmark/github-sts/commit/ece0246c30f8a8daf89f53f4ec1c37dda8916eed))
* **deps:** bump the docker-dependencies group with 2 updates ([#117](https://github.com/Depthmark/github-sts/issues/117)) ([d7ca85b](https://github.com/Depthmark/github-sts/commit/d7ca85bb39318c787fe8b041589d921027e6ac25))
* **deps:** bump the github-actions-dependencies group across 1 directory with 2 updates ([#105](https://github.com/Depthmark/github-sts/issues/105)) ([bfe6ca0](https://github.com/Depthmark/github-sts/commit/bfe6ca0c191b77b2d34aac2a50175a02c7f3a3b4))
* **deps:** bump the github-actions-dependencies group with 2 updates ([#119](https://github.com/Depthmark/github-sts/issues/119)) ([ffcdf42](https://github.com/Depthmark/github-sts/commit/ffcdf426edce00b2cfa27946723979514d5796ab))
* **deps:** bump the github-actions-dependencies group with 4 updates ([#111](https://github.com/Depthmark/github-sts/issues/111)) ([09d5f28](https://github.com/Depthmark/github-sts/commit/09d5f285f88bb280df0e93666f6a3c30b14b3563))
* **deps:** bump the golang-dependencies group across 1 directory with 12 updates ([#112](https://github.com/Depthmark/github-sts/issues/112)) ([52d9697](https://github.com/Depthmark/github-sts/commit/52d96979c805de5ef9bd3bc33513f6b1a88bc71f))
* **deps:** bump the golang-dependencies group across 1 directory with 5 updates ([#123](https://github.com/Depthmark/github-sts/issues/123)) ([490ebeb](https://github.com/Depthmark/github-sts/commit/490ebeb2cce8ee499cc196f4eb418cad4d579894))

## [0.1.2](https://github.com/Depthmark/github-sts/compare/v0.1.1...v0.1.2) (2026-09-27)


### ✨ Features

* add child span for tracing token exchange ([#88](https://github.com/Depthmark/github-sts/issues/88)) ([b167290](https://github.com/Depthmark/github-sts/commit/b167290dc9ad7fc66da7caeff8e4cebdd14667be))
* allow rate limit aware routing of the of an application ([#97](https://github.com/Depthmark/github-sts/issues/97)) ([902bcad](https://github.com/Depthmark/github-sts/commit/902bcad279a528a47e1669908d760323df19a784))
* improve docker build by running a buildkit native for cross-com… ([#92](https://github.com/Depthmark/github-sts/issues/92)) ([02c53cf](https://github.com/Depthmark/github-sts/commit/02c53cf7db3dc94455f9ff9f139e4a48d27cf890))


### 📦 Dependencies

* **deps:** bump actions/deploy-pages from 5.0.0 to 5.0.1 in the github-actions-dependencies group ([#87](https://github.com/Depthmark/github-sts/issues/87)) ([d3a4288](https://github.com/Depthmark/github-sts/commit/d3a4288d02ec82f3e9691ac869eaed95b102df9b))
* **deps:** bump chainguard/go from `dfc7276` to `ab5ed13` in the docker-dependencies group ([#99](https://github.com/Depthmark/github-sts/issues/99)) ([f5cad3f](https://github.com/Depthmark/github-sts/commit/f5cad3f1da4456a706d72c18d3b647ec6c0f27f1))
* **deps:** bump chainguard/go from `ebb11e4` to `9168db8` in the docker-dependencies group ([#85](https://github.com/Depthmark/github-sts/issues/85)) ([a26f4c9](https://github.com/Depthmark/github-sts/commit/a26f4c9acf98e3f45f9ae3eaedb0148cfc36ce93))
* **deps:** bump github/codeql-action/upload-sarif from 4.37.9 to 4.38.0 in the github-actions-dependencies group ([#96](https://github.com/Depthmark/github-sts/issues/96)) ([9ea215e](https://github.com/Depthmark/github-sts/commit/9ea215ec5514d757ef04fc53b4b80322351437fd))
* **deps:** bump github/codeql-action/upload-sarif from 4.38.0 to 4.38.1 in the github-actions-dependencies group ([#100](https://github.com/Depthmark/github-sts/issues/100)) ([9dc0fcd](https://github.com/Depthmark/github-sts/commit/9dc0fcdfb23bf422624a0daf92dcea7a3c93a4c7))
* **deps:** bump the docker-dependencies group with 2 updates ([#94](https://github.com/Depthmark/github-sts/issues/94)) ([0a167e3](https://github.com/Depthmark/github-sts/commit/0a167e39c1b2cc46810eb52f6fecc4586750c7e3))
* **deps:** bump the golang-dependencies group across 1 directory with 12 updates ([#90](https://github.com/Depthmark/github-sts/issues/90)) ([cf3a826](https://github.com/Depthmark/github-sts/commit/cf3a826f0be402f3c6984f9ca9d8c2e0cec7a0e3))

## [0.1.1](https://github.com/Depthmark/github-sts/compare/v0.1.0...v0.1.1) (2026-09-07)


### ⚠ BREAKING CHANGES

* add otel endpoint streaming support ([#77](https://github.com/Depthmark/github-sts/issues/77))

### ✨ Features

* add artifacthub.io link with metadata ([#80](https://github.com/Depthmark/github-sts/issues/80)) ([92eb04c](https://github.com/Depthmark/github-sts/commit/92eb04c21dac6d0e344fe08a12ca61c9bf3e5da0))
* add auth on the health endpoint ([#59](https://github.com/Depthmark/github-sts/issues/59)) ([6b6c898](https://github.com/Depthmark/github-sts/commit/6b6c8983e6fbf4d0fb3105f01bfde36700017853))
* add auth on the prometheus endpoint ([#56](https://github.com/Depthmark/github-sts/issues/56)) ([d698ce1](https://github.com/Depthmark/github-sts/commit/d698ce1714d36293b7dded817f4685ebb11a23e4))
* add codeql workflow ([#44](https://github.com/Depthmark/github-sts/issues/44)) ([6200998](https://github.com/Depthmark/github-sts/commit/62009980a87a7be22de70322aa4ae0ac4cc620d8))
* add expires_in in response payload during the token generation ([#68](https://github.com/Depthmark/github-sts/issues/68)) ([2f68f6d](https://github.com/Depthmark/github-sts/commit/2f68f6d236e40f74abf2b69f85e1b363583f58c5))
* add github-page documentation ([#38](https://github.com/Depthmark/github-sts/issues/38)) ([d54aaed](https://github.com/Depthmark/github-sts/commit/d54aaed0b2d7738c0cb7cce71a2e306260852469))
* add oidc issuer and kid restriction ([b5f568f](https://github.com/Depthmark/github-sts/commit/b5f568fc0e10b4493ce3c6c93946d829d0e3c0cd))
* add otel endpoint streaming support ([#77](https://github.com/Depthmark/github-sts/issues/77)) ([400a422](https://github.com/Depthmark/github-sts/commit/400a4225ced7ce2646d35d2f51978d5ad6db4ddd))
* add releasing of the go pkg ([#81](https://github.com/Depthmark/github-sts/issues/81)) ([4f608ab](https://github.com/Depthmark/github-sts/commit/4f608ab280bf92784eaad7a4bb56fe663f1040ed))
* add schema validation endpoint for the created identities ([#73](https://github.com/Depthmark/github-sts/issues/73)) ([549a745](https://github.com/Depthmark/github-sts/commit/549a745f672c71a391f09c91fc451d19959d08a1))
* add support for audience validation on the broker ([#20](https://github.com/Depthmark/github-sts/issues/20)) ([992ecb5](https://github.com/Depthmark/github-sts/commit/992ecb5d32aeddfbfe8ead2653f5dbf8bcce3034))
* add the capability to request less permissive token ([#72](https://github.com/Depthmark/github-sts/issues/72)) ([3292e4c](https://github.com/Depthmark/github-sts/commit/3292e4c30e82b64e3b573c70ef5ddac454261386))
* add TLS support and mTLS support on the application level, inst… ([#48](https://github.com/Depthmark/github-sts/issues/48)) ([deb1da3](https://github.com/Depthmark/github-sts/commit/deb1da36830b6e92aa0588ce7cd7fc4a14ba1f04))
* improve layout of the GitHub Page ([#49](https://github.com/Depthmark/github-sts/issues/49)) ([2844390](https://github.com/Depthmark/github-sts/commit/2844390680b8dbc480ab1ac5574f62890b7c155a))
* initial commit for the release of github-sts ([16b4a26](https://github.com/Depthmark/github-sts/commit/16b4a26fd13f6a31b68472d5d26175b24591aec7))
* initial commit for the release of github-sts ([034fe9d](https://github.com/Depthmark/github-sts/commit/034fe9d17e73aba8d076f6057850aa3e0e5ef647))
* load id policy from org level for repo scope ([#12](https://github.com/Depthmark/github-sts/issues/12)) ([0220557](https://github.com/Depthmark/github-sts/commit/02205576ce04fad4755527061c469527baf72237))
* performance optimization to improve JWT and GitHub API calls ([02900a2](https://github.com/Depthmark/github-sts/commit/02900a2f895de93d035cdbd5a63a69a3b4d8230e))
* performance optimization to improve JWT and GitHub API calls ([6bfd64d](https://github.com/Depthmark/github-sts/commit/6bfd64d3fe7a842832360f350556bd77e43308d6))
* record trust policy provenance in audit events ([#71](https://github.com/Depthmark/github-sts/issues/71)) ([91cec90](https://github.com/Depthmark/github-sts/commit/91cec9012649d32827c6baea923afb0a776d3eb0))
* support multiple instances of an app ([#52](https://github.com/Depthmark/github-sts/issues/52)) ([b450f00](https://github.com/Depthmark/github-sts/commit/b450f000c533f111e439401b74f0e57cf7d26bdd))
* support policies enforcement on identities ([#28](https://github.com/Depthmark/github-sts/issues/28)) ([93a93c0](https://github.com/Depthmark/github-sts/commit/93a93c0c5821d9e8d7a4cd84eaeb5b97162e7c3b))
* use latest cosign version v3+ for bundle validation ([#65](https://github.com/Depthmark/github-sts/issues/65)) ([a938c5c](https://github.com/Depthmark/github-sts/commit/a938c5c009d93c0eb32a75fa40b7242f0339cb50))


### 🐛 Bug Fixes

* add missing golang install for github page deployment ([#40](https://github.com/Depthmark/github-sts/issues/40)) ([5a94230](https://github.com/Depthmark/github-sts/commit/5a94230a8cdd20b3c771584f8a1fd530b7fa5acc))
* image not rendering in the README ([#46](https://github.com/Depthmark/github-sts/issues/46)) ([9a5d542](https://github.com/Depthmark/github-sts/commit/9a5d5422817de63bf7359fa2b8c960b5bb128f67))
* one app impact an other ([9b76f87](https://github.com/Depthmark/github-sts/commit/9b76f87286a28134e10506e45081efe4c209f2dd))
* order of codeql and go inssetups ([#45](https://github.com/Depthmark/github-sts/issues/45)) ([2286de3](https://github.com/Depthmark/github-sts/commit/2286de37cd2016045676ce32c5b836131f7cf20b))
* otlp version ([#79](https://github.com/Depthmark/github-sts/issues/79)) ([b77fed3](https://github.com/Depthmark/github-sts/commit/b77fed31e5f85ee6e553d125be40920d2dde6072))
* release please manifest and changelog ([#64](https://github.com/Depthmark/github-sts/issues/64)) ([20ecc96](https://github.com/Depthmark/github-sts/commit/20ecc96fefd549e1f7dc81f751e95dab12b80e32))
* remove labels collissions between application and kubernetes sta… ([#70](https://github.com/Depthmark/github-sts/issues/70)) ([d6a89f4](https://github.com/Depthmark/github-sts/commit/d6a89f47d18389313a8c84ffe768d4429095d0ad))
* remove permissions in workflows from top level ([#47](https://github.com/Depthmark/github-sts/issues/47)) ([cddb301](https://github.com/Depthmark/github-sts/commit/cddb3016960447732255dda3e7f39ea7a24ae328))


### 📦 Dependencies

* **deps:** bump actions/labeler from 6.0.1 to 6.1.0 in the github-actions-dependencies group ([#25](https://github.com/Depthmark/github-sts/issues/25)) ([60271a8](https://github.com/Depthmark/github-sts/commit/60271a8506a235f71e604745636703ee300e8236))
* **deps:** bump actions/labeler from 6.1.0 to 6.2.0 in the github-actions-dependencies group ([#31](https://github.com/Depthmark/github-sts/issues/31)) ([f922a7b](https://github.com/Depthmark/github-sts/commit/f922a7b5098e7d22f7f6b02aa4aa3213d4473890))
* **deps:** bump actions/labeler from 6.2.0 to 7.0.0 in the github-actions-dependencies group ([#35](https://github.com/Depthmark/github-sts/issues/35)) ([a2fd393](https://github.com/Depthmark/github-sts/commit/a2fd393f12c0ba34133ae4c9ee52ffcdda98fd39))
* **deps:** bump chainguard/go from `1510daf` to `ece9523` in the docker-dependencies group ([#24](https://github.com/Depthmark/github-sts/issues/24)) ([a68f0d8](https://github.com/Depthmark/github-sts/commit/a68f0d859c6a67bcc2107f2a8b0377b093b96135))
* **deps:** bump chainguard/static from `24dd7ff` to `f68e3a8` in the docker-dependencies group ([#53](https://github.com/Depthmark/github-sts/issues/53)) ([63c35f3](https://github.com/Depthmark/github-sts/commit/63c35f364c326e68b9dd0ff7cc54006f479b0dca))
* **deps:** bump chainguard/static from `399c8cb` to `24dd7ff` in the docker-dependencies group ([#36](https://github.com/Depthmark/github-sts/issues/36)) ([2e217ea](https://github.com/Depthmark/github-sts/commit/2e217eaa6a66ac33d46c3396ee68052a7e6919de))
* **deps:** bump github.com/redis/go-redis/v9 ([614a4b4](https://github.com/Depthmark/github-sts/commit/614a4b456bf9a4f34c71b5f262368fa26f9e6810))
* **deps:** bump github.com/redis/go-redis/v9 from 9.18.0 to 9.19.0 in the golang-dependencies group ([6d233c3](https://github.com/Depthmark/github-sts/commit/6d233c317b7842a67dcc94fa3284715e2cb829dd))
* **deps:** bump github.com/sigstore/sigstore-go from 1.2.0 to 1.2.1 ([#55](https://github.com/Depthmark/github-sts/issues/55)) ([b74d0e5](https://github.com/Depthmark/github-sts/commit/b74d0e56c47f5dc8fc5a2b95b27187d40d94017c))
* **deps:** bump google.golang.org/grpc from 1.82.1 to 1.83.1 ([#78](https://github.com/Depthmark/github-sts/issues/78)) ([bd4c45f](https://github.com/Depthmark/github-sts/commit/bd4c45fd8852e666762ac4a18090e8547983e8eb))
* **deps:** bump googleapis/release-please-action ([99cc935](https://github.com/Depthmark/github-sts/commit/99cc93593fc5e1a1e8c46c281ebc615ffdd5cbc4))
* **deps:** bump googleapis/release-please-action from 4.4.1 to 5.0.0 in the github-actions-dependencies group ([e6e793a](https://github.com/Depthmark/github-sts/commit/e6e793a82b7ff91f298c6f1f80611de16b926dcf))
* **deps:** bump the docker-dependencies group across 1 directory with 2 updates ([#30](https://github.com/Depthmark/github-sts/issues/30)) ([cffeb5b](https://github.com/Depthmark/github-sts/commit/cffeb5b89bbfbfa065851688c85fe757b83288d8))
* **deps:** bump the docker-dependencies group with 2 updates ([#33](https://github.com/Depthmark/github-sts/issues/33)) ([7995e35](https://github.com/Depthmark/github-sts/commit/7995e3572c61904ae9012ce96f440fabfc37b7bf))
* **deps:** bump the docker-dependencies group with 2 updates ([#74](https://github.com/Depthmark/github-sts/issues/74)) ([87924a8](https://github.com/Depthmark/github-sts/commit/87924a8d2353285a947b02b35f0668b4e4e799c3))
* **deps:** bump the github-actions-dependencies group across 1 directory with 2 updates ([73312bf](https://github.com/Depthmark/github-sts/commit/73312bf3691c398880b0fe0038d6e64beeeaf796))
* **deps:** bump the github-actions-dependencies group across 1 directory with 2 updates ([7d4fd13](https://github.com/Depthmark/github-sts/commit/7d4fd139dac7f18abd54e0677ea101cc8c71b572))
* **deps:** bump the github-actions-dependencies group with 2 updates ([#76](https://github.com/Depthmark/github-sts/issues/76)) ([cd4ff89](https://github.com/Depthmark/github-sts/commit/cd4ff89d0872f43147434b6a6f74a1e26cdf852a))
* **deps:** bump the github-actions-dependencies group with 3 updates ([99bc20d](https://github.com/Depthmark/github-sts/commit/99bc20dadd4ab9df75455d788779ea6a3435d47d))
* **deps:** bump the github-actions-dependencies group with 3 updates ([ec33241](https://github.com/Depthmark/github-sts/commit/ec33241a4f3390cd2152b3ebd8e51bf4fc7f09f3))
* **deps:** bump the github-actions-dependencies group with 4 updates ([3508e84](https://github.com/Depthmark/github-sts/commit/3508e8497bc78c9e475d78b2049795aed15d298b))
* **deps:** bump the github-actions-dependencies group with 4 updates ([f5900c1](https://github.com/Depthmark/github-sts/commit/f5900c126eb66548c7e1e48be277819f631a3058))
* **deps:** bump the github-actions-dependencies group with 4 updates ([#61](https://github.com/Depthmark/github-sts/issues/61)) ([78069e3](https://github.com/Depthmark/github-sts/commit/78069e3b0c3798eb0e944e35c59f350207d44a41))
* **deps:** bump the github-actions-dependencies group with 6 updates ([#54](https://github.com/Depthmark/github-sts/issues/54)) ([0d30154](https://github.com/Depthmark/github-sts/commit/0d30154c307e3f92169a6945a182c45d147b01ce))
* **deps:** bump the golang-dependencies group across 1 directory with 3 updates ([#32](https://github.com/Depthmark/github-sts/issues/32)) ([47f007b](https://github.com/Depthmark/github-sts/commit/47f007b21629813f66bb9dea5c40cc9d4bf282b9))
* **deps:** bump the golang-dependencies group across 1 directory with 4 updates ([#75](https://github.com/Depthmark/github-sts/issues/75)) ([817b7e4](https://github.com/Depthmark/github-sts/commit/817b7e47f4088d3e35fcba02e8a62e54da6a7f68))
* **deps:** bump the golang-dependencies group across 1 directory with 7 updates ([#50](https://github.com/Depthmark/github-sts/issues/50)) ([aa16e0d](https://github.com/Depthmark/github-sts/commit/aa16e0d687048a6e6d2346a4ac03e28271444265))

## [0.1.0](https://github.com/Depthmark/github-sts/compare/v0.0.4...v0.1.0) (2026-09-07)


### ⚠ BREAKING CHANGES

* add otel endpoint streaming support ([#77](https://github.com/Depthmark/github-sts/issues/77))

### Features

* add artifacthub.io link with metadata ([#80](https://github.com/Depthmark/github-sts/issues/80)) ([92eb04c](https://github.com/Depthmark/github-sts/commit/92eb04c21dac6d0e344fe08a12ca61c9bf3e5da0))
* add auth on the health endpoint ([#59](https://github.com/Depthmark/github-sts/issues/59)) ([6b6c898](https://github.com/Depthmark/github-sts/commit/6b6c8983e6fbf4d0fb3105f01bfde36700017853))
* add auth on the prometheus endpoint ([#56](https://github.com/Depthmark/github-sts/issues/56)) ([d698ce1](https://github.com/Depthmark/github-sts/commit/d698ce1714d36293b7dded817f4685ebb11a23e4))
* add expires_in in response payload during the token generation ([#68](https://github.com/Depthmark/github-sts/issues/68)) ([2f68f6d](https://github.com/Depthmark/github-sts/commit/2f68f6d236e40f74abf2b69f85e1b363583f58c5))
* add otel endpoint streaming support ([#77](https://github.com/Depthmark/github-sts/issues/77)) ([400a422](https://github.com/Depthmark/github-sts/commit/400a4225ced7ce2646d35d2f51978d5ad6db4ddd))
* add releasing of the go pkg ([#81](https://github.com/Depthmark/github-sts/issues/81)) ([4f608ab](https://github.com/Depthmark/github-sts/commit/4f608ab280bf92784eaad7a4bb56fe663f1040ed))
* add schema validation endpoint for the created identities ([#73](https://github.com/Depthmark/github-sts/issues/73)) ([549a745](https://github.com/Depthmark/github-sts/commit/549a745f672c71a391f09c91fc451d19959d08a1))
* add the capability to request less permissive token ([#72](https://github.com/Depthmark/github-sts/issues/72)) ([3292e4c](https://github.com/Depthmark/github-sts/commit/3292e4c30e82b64e3b573c70ef5ddac454261386))
* record trust policy provenance in audit events ([#71](https://github.com/Depthmark/github-sts/issues/71)) ([91cec90](https://github.com/Depthmark/github-sts/commit/91cec9012649d32827c6baea923afb0a776d3eb0))
* support multiple instances of an app ([#52](https://github.com/Depthmark/github-sts/issues/52)) ([b450f00](https://github.com/Depthmark/github-sts/commit/b450f000c533f111e439401b74f0e57cf7d26bdd))
* use latest cosign version v3+ for bundle validation ([#65](https://github.com/Depthmark/github-sts/issues/65)) ([a938c5c](https://github.com/Depthmark/github-sts/commit/a938c5c009d93c0eb32a75fa40b7242f0339cb50))


### Bug Fixes

* otlp version ([#79](https://github.com/Depthmark/github-sts/issues/79)) ([b77fed3](https://github.com/Depthmark/github-sts/commit/b77fed31e5f85ee6e553d125be40920d2dde6072))
* release please manifest and changelog ([#64](https://github.com/Depthmark/github-sts/issues/64)) ([20ecc96](https://github.com/Depthmark/github-sts/commit/20ecc96fefd549e1f7dc81f751e95dab12b80e32))
* remove labels collissions between application and kubernetes sta… ([#70](https://github.com/Depthmark/github-sts/issues/70)) ([d6a89f4](https://github.com/Depthmark/github-sts/commit/d6a89f47d18389313a8c84ffe768d4429095d0ad))

## [0.0.4](https://github.com/Depthmark/github-sts/compare/v0.0.3...v0.0.4) (2026-08-21)


### Features

* add codeql workflow ([#44](https://github.com/Depthmark/github-sts/issues/44)) ([6200998](https://github.com/Depthmark/github-sts/commit/62009980a87a7be22de70322aa4ae0ac4cc620d8))
* add github-page documentation ([#38](https://github.com/Depthmark/github-sts/issues/38)) ([d54aaed](https://github.com/Depthmark/github-sts/commit/d54aaed0b2d7738c0cb7cce71a2e306260852469))
* add TLS support and mTLS support on the application level, inst… ([#48](https://github.com/Depthmark/github-sts/issues/48)) ([deb1da3](https://github.com/Depthmark/github-sts/commit/deb1da36830b6e92aa0588ce7cd7fc4a14ba1f04))
* improve layout of the GitHub Page ([#49](https://github.com/Depthmark/github-sts/issues/49)) ([2844390](https://github.com/Depthmark/github-sts/commit/2844390680b8dbc480ab1ac5574f62890b7c155a))
* support policies enforcement on identities ([#28](https://github.com/Depthmark/github-sts/issues/28)) ([93a93c0](https://github.com/Depthmark/github-sts/commit/93a93c0c5821d9e8d7a4cd84eaeb5b97162e7c3b))


### Bug Fixes

* add missing golang install for github page deployment ([#40](https://github.com/Depthmark/github-sts/issues/40)) ([5a94230](https://github.com/Depthmark/github-sts/commit/5a94230a8cdd20b3c771584f8a1fd530b7fa5acc))
* image not rendering in the README ([#46](https://github.com/Depthmark/github-sts/issues/46)) ([9a5d542](https://github.com/Depthmark/github-sts/commit/9a5d5422817de63bf7359fa2b8c960b5bb128f67))
* order of codeql and go inssetups ([#45](https://github.com/Depthmark/github-sts/issues/45)) ([2286de3](https://github.com/Depthmark/github-sts/commit/2286de37cd2016045676ce32c5b836131f7cf20b))
* remove permissions in workflows from top level ([#47](https://github.com/Depthmark/github-sts/issues/47)) ([cddb301](https://github.com/Depthmark/github-sts/commit/cddb3016960447732255dda3e7f39ea7a24ae328))

## [0.0.3](https://github.com/Depthmark/github-sts/compare/v0.0.2...v0.0.3) (2026-05-02)


### Features

* add oidc issuer and kid restriction ([b5f568f](https://github.com/Depthmark/github-sts/commit/b5f568fc0e10b4493ce3c6c93946d829d0e3c0cd))
* add support for audience validation on the broker ([#20](https://github.com/Depthmark/github-sts/issues/20)) ([992ecb5](https://github.com/Depthmark/github-sts/commit/992ecb5d32aeddfbfe8ead2653f5dbf8bcce3034))
* load id policy from org level for repo scope ([#12](https://github.com/Depthmark/github-sts/issues/12)) ([0220557](https://github.com/Depthmark/github-sts/commit/02205576ce04fad4755527061c469527baf72237))
* performance optimization to improve JWT and GitHub API calls ([02900a2](https://github.com/Depthmark/github-sts/commit/02900a2f895de93d035cdbd5a63a69a3b4d8230e))
* performance optimization to improve JWT and GitHub API calls ([6bfd64d](https://github.com/Depthmark/github-sts/commit/6bfd64d3fe7a842832360f350556bd77e43308d6))

## [0.0.2](https://github.com/Depthmark/github-sts/compare/v0.0.1...v0.0.2) (2026-04-01)


### Features

* initial commit for the release of github-sts ([16b4a26](https://github.com/Depthmark/github-sts/commit/16b4a26fd13f6a31b68472d5d26175b24591aec7))
* initial commit for the release of github-sts ([034fe9d](https://github.com/Depthmark/github-sts/commit/034fe9d17e73aba8d076f6057850aa3e0e5ef647))


### Bug Fixes

* one app impact an other ([9b76f87](https://github.com/Depthmark/github-sts/commit/9b76f87286a28134e10506e45081efe4c209f2dd))

## Changelog

# Clasket web release-hash log

This folder is the independent public record of Clasket web releases served at [https://clasket.com](https://clasket.com). Cloudflare hosts the site, but it is not the only source of truth for which build should be live. Each release records the SHA-256 hashes of the deployed files, and `releases.json` is signed with an Ed25519 key whose public half is published here.

This log lives in `web-releases/` of [github.com/clasket/agent-sdk](https://github.com/clasket/agent-sdk). It does not change the npm package `@clasket/agent-sdk`.

## Signing key

- Public key: [`release-signing-key.pub`](https://github.com/clasket/agent-sdk/blob/main/web-releases/release-signing-key.pub)
- Algorithm: Ed25519
- SHA-256 fingerprint of the DER SubjectPublicKeyInfo: `69da7c38457ae7fbee0160538ad1f812402ed98ef087f9d17e816f53b7eac57a`

`releases.json.sig` is the base64 encoding of the raw 64-byte Ed25519 signature over the exact bytes of `releases.json`.

Check the fingerprint yourself:

```bash
openssl pkey -pubin -in release-signing-key.pub -outform DER | openssl dgst -sha256
```

## Releases

Newest first. Hashes are SHA-256, lowercase hex.

| Version | Build | Deployed (UTC) | Worker | bundleSha256 | buildManifestSha256 | headersSha256 |
| --- | --- | --- | --- | --- | --- | --- |
| v0.112 | v0.112-20261230 | 2026-12-30T22:14:43Z | 129 | `9cc45d1e636094e866da316f55b4247082f4653ef52e05b6105da8dd9b05b042` | `816fce45b28981a4650be567ca92b2caac9010053925ca5641cb7a04a8ea8ba8` | `df31ce7c5ed190cc583d152ddca3ffd833604d29b56b14d64f9988ea564d4d39` |
| v0.111 | v0.111-20261230 | 2026-12-30T19:17:29Z | 128 | `96128dd6ae488bf338c41d077c7be1e564368f59ff36a9bc12a9fe530d2a28b4` | `18924ef4d10ff4f67aa51deb12cd1e39da4317ca4eb8aea6fad15e385f561997` | `04177716b05e263c0601f920aa46a8f59f658c9176c5b5890787d305b2cc7dc6` |
| v0.110 | v0.110-20261229 | 2026-12-29T21:31:42Z | 126 | `a518cc2027df135703eb4870dffd937dc1c4bde898983bdbb25757fd91e61da3` | `2237b7a71db469821905bfd79d24c54236532bbf16c3d59562220744d31eef1b` | `d41d42dd41111ee3e9904499c7b6ae5436484771f6970dbadf4e0d1b40b9aad9` |
| v0.109 | v0.109-20261229 | 2026-12-29T14:49:41Z | 125 | `0cbcbd2993e1e5598b8541d93e047561a2e89847d2f9c059ccf1de8c5c425ed7` | `4b95be2096155716c564d32b7c4aa870cea2fa18301c70c1adf859a5e360a229` | `cace9a69942bb6683302d5646193719bd600b940c59018f27548f15934bcdaea` |
| v0.108 | v0.108-20261229 | 2026-12-29T12:05:25Z | 124 | `540b928e1cc804d2730d372512e8e6d234d6a4e597334ce7f6e5030ba2a144a7` | `d07a457c8dd6aa08bf3d43537c31b41d0817f339c4575d6b2e0fc6c2e86368f4` | `6d5a527ee4b2cdbbae9c1529578b175458d5051982d6a7b0b1376c4cc53308b1` |
| v0.107 | v0.107-20261228 | 2026-12-28T21:28:54Z | 123 | `d9524df50e4b8ca37e11438190a648e24e10a2aa9066b6ad7efe160b2d71a4d3` | `d398d6ada7a2c07ab63d79ba418cd69f55def792672a670b7edb24cab1edab5d` | `4bf2064289e1c6a2682e9bacecdc6f45cc12c11d2ee5cabbbbccd8f2b1eefdc6` |
| v0.106 | v0.106-20261228 | 2026-12-28T20:30:00Z | 122 | `15edfb72414ffd388bd7abbadcb6bc363036c48853ccda0259dac42890676a4f` | `5c256e21a85eff6f9811adac50824fe960619c1ce4199be47950212fbee26da2` | `0642ea84e815065e0f5c2f300bf76c412f77f87cc4b1beb045136991aced819c` |
| v0.105 | v0.105-20261228 | 2026-12-28T15:30:32Z | 121 | `3c6875eb43838ba834df447772db20e9035c3443b256d182bef1c36a46f62335` | `2f14f1266a90fd37eebc99312199b8ce4e400d4a44d0b0e37db0723f8c98ad95` | `801e149f29123dc162ac960a503f4bfdd6274707b6b292da06bbd6e0330294e7` |
| v0.104 | v0.104-20261228 | 2026-12-28T14:26:37Z | 120 | `59d7bae9f8c97b424c353183b60293d8502a33e6cd819a3aeaa24a313bee6500` | `54957e6420ff48cc157dd419835e79b85c0b4a0551dcf1d44ef87544daf007c9` | `2f9291b8df481427e507c84e76326269e988f7215a226b7b0095ba2086d23caf` |
| v0.103 | v0.103-20261227 | 2026-12-28T00:02:41Z | 119 | `ba11bce9cdbdfe8eb0a445591d8478cd3d9009ab060b5401471f1c3d691f6cac` | `b9492ae6c228430cad8cb374ba3955bb41aab822008bb3d270b372a2f6dc12ef` | `46017ffb41b22c25a18ac812ba6f08f7b8e6729a0045b52674183c75dfb75888` |
| v0.102 | v0.102-20261227 | 2026-12-27T23:38:29Z | 118 | `0dfca1ca38681f5f760fa6fa47e18227e11dfc9e9c275b3ff87812e97019e805` | `1b2898b46b44137988e71385c746f6bc0a17422aa9acd906596f5a7b9fbf3556` | `b86ce620ccb7e4ad6128f184e872e6ec336f525aadb757a0c50d4e55dfd9bfd0` |
| v0.101 | v0.101-20261227 | 2026-12-27T15:43:41Z | 117 | `630f8069e6bee43892c341d1952f6b3e27748e2318b934fc9331b8c2d7677c24` | `85b5ef83e70465c432100cfd40152df93d1efc813153c8268c537006bf52f6ea` | `388b7e451e56dc391d3b4b8261a9943a31b8ad38703b5e42c57383801f59a0d2` |
| v0.100 | v0.100-20261227 | 2026-12-27T12:25:35Z | 116 | `53e17df3c80088f47b7f5b6699f8598f811bbe9e1c22b8f371755febb515c996` | `345a82adc76d62ef8bc6955c8456339ecac3692dffa76a248133b101847f289c` | `b10185383ab16f22ec83a57f0859f40b2aa6da08e6632fcf93cc2df44516ecad` |
| v0.99 | v0.99-20261227 | 2026-12-27T12:04:30Z | 115 | `3c9b5cf8936c4c12b1f56cbef6aed52c966cd1807dd4887407dbc5fcca087360` | `d10d0b78d0fa20d857d1894b9307f20af045515971ae53b3e97e57f7fa2e84f7` | `8fb90a2c4bcceecc8ad90527584677f619dcb86649f5d0761a8b0f91ba28001f` |
| v0.98 | v0.98-20261227 | 2026-12-27T11:21:05Z | 113 | `6e3a0791b2310c76d2d2819a17330728e5df58280144cca6813ffc14738f44ac` | `8cd02d18945af6c76a6ff1e182743d727b5e88906a6fe684e754787f5d3b9241` | `6605be40492d81ccb4d8f5a97665eb1fd361aaf8e3a9f5058d5ec1453c69fb15` |
| v0.97 | v0.97-20261227 | 2026-12-27T10:26:51Z | 112 | `6af6c13ef03f2dffde374700046a1320cf9ba3b14ab3f7bf6614db831a52d1ab` | `03e8b391352d8e86d0f384eaaeacfd195ebaf93e4d489b352ca91d99523c081b` | `c08e709c5d3ac9cb51f30d5aa6221674a98f20a651136eb54364270541818127` |
| v0.96 | v0.96-20261227 | 2026-12-27T00:36:15Z | 111 | `1284676abab6a273e11c94ae88ed12b883bbca6324dd803da29ace4370f64fa2` | `1e5e1bfe3130c061292ab1e8e3e3458e5ba071574d42f29b72952bc861a241c4` | `daf3b1c41d17dd1c234884dd15e961df9fb9bdbf5471348137eb82614dfa8fcb` |
| v0.94 | v0.94-20261226 | 2026-12-26T22:52:13Z | 110 | `ef7e5347437f682b1e362a6c670f1d3af7d7b58b8bf6654858e08a478df8cf8f` | `93dacf2ff5fdefa13376f509e4944bc5b4b1a71b921753ecc9b568941ed73fe5` | `95c05ed925426631023f64e5c7cd0c9515a4517d9c94911ba798fcfe3959e21f` |
| v0.93 | v0.93-20261226 | 2026-12-26T21:54:00Z | 109 | `b27690c289e3f223c8ffc3bade016fd3089f5dd9e11529a8846165c1dc99f7bf` | `53075ba3d58973b0c52d8eb038a7e3ea3978e2fcbf7596fce45e8c2cdcb91f88` | `1e5185efb5b0d95173f0c50ea685dc7648428b68260de07273706b02233dc2a6` |
| v0.92 | v0.92-20261226 | 2026-12-26T19:23:37Z | 108 | `f8cc2e9525424be1e4a149ee667482a5af5b8a5394ea8d750ee7e0854fca80af` | `73207323e844c7a05ab634cdc711fa46631b78845d9932ede55d491587f17c4c` | `2c63f78e2fb41dfc96de42c4ef7722e37c43784d433055b840974ce94acd67b0` |
| v0.91 | v0.91-20261226 | 2026-12-26T18:41:36Z | 107 | `3e3b8a2a5575616ff8f799fe9fa6bf4540a700a9912a1ae4ffe1091275fefa80` | `f2e72ac0885228edbe59dc2f784c9200cc1ed0bb5d7f8d9587673f4a8f4cbb67` | `d7ff3281bc734cbbf480731b19c55c86c89353ccf513b85748fe2e9de1520bb4` |
| v0.90 | v0.90-20261226 | 2026-12-26T18:06:50Z | 106 | `b008bd6071e230e53e04548d38887f2333b58af2b818239bd0ef4ad734c0d5f5` | `f20c5c53d51432ca885eeb304a144d8771185e8be7d8a4c2db559ea586b4ffd9` | `84449631b2bd50e306efba6c0ee7a772483e4e95387debc563759606b85332f8` |
| v0.89 | v0.89-20261226 | 2026-12-26T17:32:11Z | 105 | `1514f71409a0a2cb890f451bc531d0d962cc255c0c0b4d752387d3f293912475` | `701d9d309879e5738f6cac72febe34433d49ca18dc1be6a424e011f50ec467a4` | `359e193bd4cad2663de8ce16bfb0539b6fa9b4585fb0178c909d75a4d7a14c64` |
| v0.88 | v0.88-20261226 | 2026-12-26T15:39:09Z | 102 | `a3187e8749b2e98e45c71640d9a3eeca48edf77f3d581063eb31ab136cb3f6bb` | `2dc42d744f9c3156bf6dc105f69be7d65ef0f03e33ddf6b8f44451c1edc29903` | `1b8c26d7eef52b7e7174d4e21744efc85c8c27d675aac97401b61d5579686b8b` |
| v0.87 | v0.87-20261226 | 2026-12-26T15:18:48Z | 101 | `d59a739c40195140feaa321f24de0356a4bbe6c698500e3846840c6e77372d66` | `e473b0990cc005291a84fe1fac806f7cecbcee0620688a4dee96dc0d3ac5626d` | `a7871ab57b27e9789563e8f060f0e397a693df40c21150244cbfb0cf4ba671e7` |
| v0.86 | v0.86-20261226 | 2026-12-26T14:11:18Z | 100 | `57b7ebf1752e9d056fc16fd8943e38eba170e821d21fb450b8be82bdfb5ed15c` | `252e3e19d049cbad80b852fb5bb71408bc7c8aeab97324d91facf21fae16b05d` | `d3c9a9e14a8a5f9804b80f0528d0e5f4c41b2984eaba59feca049f36e34fd208` |
| v0.85 | v0.85-20261226 | 2026-12-26T13:35:19Z | 99 | `333b25d8f4b85b9a62cf493eb9f2d5242786454669834cd2d770e90d4bc4e6b5` | `82604af1c7c29361eb5680228d39fa14ebdffe1ec8d3237b8cfde43389f927a9` | `77e8d7be33a9fd7a424586976a132ebaadb9feeb3f70063b6cdb356b730829f2` |
| v0.84 | v0.84-20261226 | 2026-12-26T13:05:33Z | 98 | `870257df4cf3324892ceb6ca89ac8f5bcb309c51576f0e6054a9ca8276456bfe` | `9f78a5972c0a425ac430ef946568024eeb7a93f8379bea9905b586602e346fba` | `db523dd816b84e7f77d5e91266e994f2903804638504aa6e0ce31fa49c5d62e6` |
| v0.83 | v0.83-20261226 | 2026-12-26T11:38:14Z | 96 | `2eecba08b9b2d3c7d9c8193c32ff8f7ffc223e266fc0f85399a71679986a25ed` | `5b4b437abf6289bbb6b412291b4e42924298556d0836239f95545be0e5ae0b95` | `c23992c41dd749a0fb67215d847635e510acabcc1d873b10bfe1c5ebf60e1955` |
| v0.82 | v0.82-20261226 | 2026-12-26T10:49:12Z | 95 | `e36237bda4fb2931bb1ce75ae3aa90a187ea421744dd6ad7c8ce50f80a170d20` | `0b050bb46911d23f14917976fb73a25fdee6703c4014f3e43b6fb393834dbc23` | `68fac5fd005bd94c9fde965b0893fa335adacc2875061b09423e475ff7fcbc91` |
| v0.81 | v0.81-20261226 | 2026-12-26T00:36:49Z | 94 | `9aacf169c956196335b162e5261ffde79872e3d7b7f110505347461f55f81831` | `e1523f4dcdb39e6d2893d1cb45f56ecb33ca1ac3313af8e854759b558733b42a` | `ac92de0794ec1d63a1a2e70c0447c34c9be2ef755f3058c54392655b504c2203` |
| v0.80 | v0.80-20261225 | 2026-12-25T21:46:50Z | 93 | `5b724bf0b4acd3ade96fb8abc9ea73d30f3db69b6c51a260330fc9d9267439e1` | `fb0226e9afc61ef8cdb46696de2c0a113990114637deb55e9e6da3f632065f3a` | `6f7bdb06769f36c4f602167ab3e40444166a1e2d294c37c45eafb84945060c83` |
| v0.79 | v0.79-20261225 | 2026-12-25T20:48:27Z | 92 | `c913e758410f990fe3976677fdfdce921973f01a649966942a601eded3a3e5ef` | `09f714dcb615da89b2e786278f88e1bd5592a36a3ee609fa43bb08cc0c264b4c` | `1e6facd89513a2e453d005ba21bd86cfec4f10f084a7833006be007664e108de` |
| v0.78 | v0.78-20261225 | 2026-12-25T15:45:18Z | 90 | `9f9a015dc5763a983081e597632f005b9e8932198e5db6fb3d81e3896768536b` | `8004455cad91fe3ff11dc406ea058342ac3b4e55c7e0574a21b2122d94a7fa74` | `6339441c2d518b2c5b695f5d84b9e25c1f8a8f7c355ee9c5b789cc710af47803` |
| v0.77 | v0.77-20261225 | 2026-12-25T15:16:22Z | 89 | `8d8ad867cdb4747c02f36e5c4600312c9f205b077742a3c2d244c45de85dd2aa` | `5f8c3c1c34001ed38a37a9ae5a0b8014539aaff5c25d8f4cdf4e67cbad1cd42a` | `db2be08f3c565d8889d063042df8ee2f3b225f8d05f00014fb4c4517d5c81777` |
| v0.76 | v0.76-20261225 | 2026-12-25T12:47:58Z | 86 | `e2e9c8b0ad815f21a80384a4d699a7e1f6d55da807ae92f8e4acdc4419bd9eb4` | `189e93b69a0ac58dd6867d05cdea0ca518b0f7bbfe7c1489a68d20818d808abb` | `55c75866f507c1bcda20f9f734c81d40da442eaa3bda86dc53307488d8548742` |
| v0.75 | v0.75-20261225 | 2026-12-25T12:27:44Z | 85 | `37115f4f3bad90630ef13a25e18d085fdfb2f2e535936dcd32a9857b98899fee` | `4453b2d3533286541bd3b7a396eb00d66c871b4babd6bcdb3ffeb15ea374fc33` | `1357745f94301290a8162594b62683d270c2f185645b8ab3b451046b63aeb75e` |
| v0.74 | v0.74-20261225 | 2026-12-25T11:37:19Z | 84 | `125775273045c49e4e32ae2d7f5a45becd2ef79d6d8ff509ebe72d0e8cafd788` | `e4a91a006479d61a0427013aedccce49e2095a4ca5492875117ab97459385772` | `62d67568c60935e5d43abbe2bf45feed6b0fc72a939a3a7c6ba265f029bfb845` |
| v0.73 | v0.73-20261225 | 2026-12-25T10:59:03Z | 83 | `9f96b1da8db21b425703cbf56fed7e8d4ebfd99f770cd3f221bec168485867f6` | `7dea6fb27661ebda318472028d74f7c2815332cfc874f7908d178db7f144a1f0` | `e89f2d36940ab88355ff29d53127515dab09efa1fc5fc2c16f83eb707e4f9162` |
| v0.72 | v0.72-20261225 | 2026-12-25T09:22:04Z | 82 | `66e0be99a7a9ac7451dfa6042cbf1f64bbca0408916fc802cadea22b4d4acbcf` | `3715a1a4c24318f6088c3f352e8abc235c3cd91a79aa02d72efba2a1740314c0` | `1f43e2288746707df69a28e66bfbb3b0aa48d5cebc533c02625a686c71c9c776` |
| v0.71 | v0.71-20261224 | 2026-12-25T00:12:32Z | 81 | `3f21c06434ce51d2fa42d6edae116ee6a1663ba8fc3813d182c7d3a5e5d191d6` | `f63d36ab68e5fe39a589a9ac51a0df3415b6afb073051597cffd15338a9b0e76` | `8d9f263cf042bbea03769b671aede94211d8afb4e85d509d3e2df524132e5139` |
| v0.70 | v0.70-20261224 | 2026-12-24T22:29Z | 77 | `20133dfd68fca3cc154b1c3473c3259ca122798244c17d05b01c9ddb9777c003` | `ab808b30a55addc8feb7d5921841e5953932dc0e9f14763c82643e7803cb67b5` | `ddad4d3303fc4eb6358d1842f382c989990cad6b9bd603c7261d6e028072c3ea` |

v0.70 deploy notes record 22:29 GMT and do not record the seconds.

| Version | cspSha256 | indexHtmlSha256 | appHtmlSha256 | agentsHtmlSha256 | swJsSha256 |
| --- | --- | --- | --- | --- | --- |
| v0.112 | `3858baf598d5ada8c363d44f5a61be010ae28a1aaa53fe989ea751542f699bac` | `3c7d6c9bfdf910f8a364b9180cfef34d67d76d889e0be4b83d0b37ddab1f457b` | `aaffe4d98e95ed714bae47af71f007488fc788f83ac49d4cea6fbefa5b4b500c` | `316fecc8af99c3fcc6833044b96e350079fe80829f76c7aef3317f8b2eb2ff5b` | `50f36f474508373f105ac47dbf49774ef765f717ed1c5bf836243bd3fb9aefef` |
| v0.111 | `17d66db4a8da2780a69f0fbf2a5a1e93c2a42e8636c92fa27a4df34181d08111` | `5f9f69b32c37b2bd308dea0e1dd6089206a8537542e6e71ae7e65c10f45ae2b6` | `a3b331964bafc4d53a1a278b74c26c7afc039323a624fa0217fdd66e88ded80b` | `e7d202370eeb9a45e9f5640c3f5845d0c03f8a6c72e73f19fca0b5c2f3ddc84f` | `28baee7cd88a2b5e5a993aed15143c80fd955b68402128076e5ed711b38ad558` |
| v0.110 | `99144e1d5e6b64d28f7af4b41690ddeb92be9d3a23dfa2094b729ab96b50b5b8` | `314c198fc309d2dc0d0f076df97284afddfa18e65410b132bb44b0996ca12ea5` | `e3359e3787fe563f58c1f380d503f36a999e79172593915fdee3b2559443a230` | `8bc639a2870daae92d640c8837e48dd58fdaccaee4695595b661163af81dee21` | `e5574801884a35d2600022362a648c2fb4e47b0b516e4ba6d354a7085d19a156` |
| v0.109 | `f0e36ad9f672e84a5e04e18615641f2b4a8660229dd4f9f5002d73677f2b0985` | `70700b4d501c897c49e85c92c1904dfc4d7cb94aeadb67d4773f5d188dae7e72` | `d72ec7e27970689a69535729171dadfb520dcf7aad8c4d07e900d566db37c3d4` | `fd1ade111feace4aeae4cd599935289153e79e39721c1e7e000dc04dfabd6cb4` | `e9bed9ff44226ec6c163550ed9430ca98a038ff4aefec85b7e6d4b1528773943` |
| v0.108 | `e8fc1498116a2af865dbfa3256b21420a0bc61e86ed0d54b8aef1e1e164ca89b` | `14291c1a3e2a21ef8d86583151841bcb43951252397e09abc58db5bf92fd6b5b` | `c4178ad405274abbce69d223acf27bf6c81cc368964a24b7b538d7584d672880` | `024eac6f069d19ca27eb6b28d4c9cb9d6ec1e98089805a9f2c5d0b9e29ce5b10` | `c944d4d6f1b255ba6a839900f31c58b0df899915506bb340c469788d4902092e` |
| v0.107 | `81fec81b5b656620c3da117536317f7b2a85a42087e249ab9a7bdbd35c0be238` | `40eb8c2ab5b1a30ee80a4b3f4f1df63103ccb7187764cc98974a538001d6a4e6` | `c38124e310dc9dd9a91d5928a75ad2d5e73cf25c9d8b5e288c077e1206f7f23a` | `8446be3522f7cc0d5af7439cce4fb81aa83a1418aedcfd3d4d7737e6547b7a47` | `bfa3ad0927b922fcf73f76985b74cd983b2d9a91778c9b8f216f76caafd7c43b` |
| v0.106 | `e55c962029e855fd5907dbd3581b6dc96c2ae81663e7c98098dc6c2c195458d4` | `d0efe2de115414c22a6f1c7ee659011be2508929066b832727997a6634964ee9` | `462c16e92c7eab7bd97269301243f9a0e921165a23e921e7e44450e3471bbc35` | `92417fa4d94982c828bf9880bb81a25ab797d2bfae12902374ee0c44a72b6da7` | `6474b995c85eba701fce0ad677f9e1c546e56d428cfc9e10a96fad3c02eb8c6b` |
| v0.105 | `f8f7c2a528974cb5639d0dfca0a30e745091cdc95c96268cf231b53ada8d2000` | `bf98246ce75c57611116df1c3dfdeeb23fd670a7b2c2edfd7b50ae27d9eab8e2` | `9396c9ca73eff34f35a13452dc2256b01e070a0920d3b587aea7fc2d85eb9326` | `71744d2a61bfec4c67fe24b44c8f0be630ccaedd0806655d75a2236721a6afce` | `caae46116417d625b8c1e59070deb636b008262ae563c65997242f81b15cf741` |
| v0.104 | `de4558a029d3a8eb0df60fbb173d4c2d7b9c6737e36ad558d7a8992ea42ea785` | `a0ad846383b281438e7ab967dc8e1e3fa03f0c61b8c2d3247b4ac74b0cde2689` | `bb36e11c684421789c08e5655699dd93e25f7d46665668d1f274c1957af7613a` | `2772ea590e4557d26a3456202ff5a1f06fe3ca1982372812c9cb75202be780d8` | `5dbcd32b18ae83df9411cc98c5ddad25aea7db361bac7160fc28736eccdd1f74` |
| v0.103 | `080ec044683c63da9117ec4784a08b4bf1b2a5247974e4988f466cba88670674` | `4014556096b83db71f2b4dea10b8ac79d72f5b98b432f7c52492604c99b07e44` | `2ee7d579db50e32293699395ebe0879075813ce759b01e077cad078814624627` | `4298ff958230647259a1d768643691e50404ac15b90d1c0c38855a220937a60b` | `b7d86f51d991c8b0727db81bc557f4c30cb7aeaad06aef104e2c1a0000968060` |
| v0.102 | `33be7a36bf5175083e9a3ffdbe94fd7e65cbedde2c9ec4a15eedff32c546b5d7` | `fe33d0fa621898a0e656fde6559473082b1656a04e52a5974235646774015b2b` | `002eb9284ea77c3d7ad4e7333b56a14c80aebea8b8bf15b4cdfdf2c2fb76d6ca` | `68546d71103733c5aa90ebffdd71cbe4676511b06e9619da8658b4aac61f297f` | `f0480124099f4d5790c71c388e9e20ce8ecd78a87914064e34408a47bfa8234b` |
| v0.101 | `0079a25f0bcdad529fdb9c3b15ec9e3768849b7ecef99b46c7209077c3015a7e` | `a087e4027eac0902c9e4a202e6cb4ae98ba4b0ff62ab1e26e35aa81503c98ff6` | `7a52e40b744718e16f9700e783d4202e6a0819fbe9c8098b3a5e998bc5495b88` | `16694f6f34feeaa7330a0b0ba5b7dee66b1bed8ea4f35f76626b9760b92ab380` | `ce0e0c3e3aff5d408bd05126eea917e17783f323c43067b1fee87d3160bcdee8` |
| v0.100 | `cc17a91f93400f8147a0b1ef37112048076f6db49c2baed1ad12389b1663b3b2` | `0a9a6fa08f5a0dac6755bbb7e42475323e834880e501d1195e15826d049ea049` | `16863468d474cf962ad8cdb8a957fd0ed768b112a9c3222f1f4f502ffeebf24d` | `c0d607360f0139817fdd7dc64cb5fd517ae79944a13e6f353a3f3fd21f9048f0` | `a3d09cc6bf48a785020501370339921fca0a3523b6f19e772298885e62371f4f` |
| v0.99 | `ff076899d2e9f7b9b266770fbcb00a4e6b6744eb807b9625b55f8680dce30d58` | `b3966e724b14ade234da8b640d9209afe4a921755211c407ccff77cfa786e9b3` | `a7d23fab520ab92f22841fd761021f469794dfee36635725fe961accb191b378` | `b889022ab2da75816f9777938c396515aa6e98e543aaa8426ad054727628e7c1` | `1dae4fba123f6c1dd3530ab8e73751910baaf2ce84148912b2a8f60aa3ac5773` |
| v0.98 | `5a311180fa9f6ee74eb3eadaddd4f3a855ecdd20257ca0428eed2233df44bd75` | `3b06d8a636d096005b4c4e57fdf619dda61d0dff06102b30e163d6028b54002f` | `6505878ecc55177f840e196ac543697a9a9c8398f8e288e1c1ee941ebbd9ada0` | `3657ebe10b4b2248ba5c227dece3be9b0a115cdc05c8b25efe2df11ee00c3958` | `577d60fdffbf72434943cb5cd9af89faca038cb969f6e800698ffb7568b6c393` |
| v0.97 | `ca35bcdb36ec956349047f078d4ebac20ec7886a11d89abef580792b9d9be7df` | `96020d6a1f7959c234d7ab88c80f0ae54da73c89260e59f789d0cdfbe35ede6e` | `8e8f9ff52df294e153cb93b4a7546a0202ce3ac7ad076656546acd0edd65b0c6` | `6998ad8dd23eb043880c01e0c15664c9ce250ecf1c069107f67dafc8dd65aab8` | `03e4e9633553bc4e8753fd696e50bbb67e4b28e66e6e77d59d512bb5ae73b275` |
| v0.96 | `b794b588d89a26b940f17ac9d640e00a8bd69eb97147413873284d8c7c265d54` | `6713c94721e00a147409405888dc6b2cf3101d14be932df55bfdddf2f88400b5` | `67bab1b9b7149f392b31c923534d33a0f67bbae02b1d7c832f3884b5c9647185` | `71316fe474f8878f92ef35c085086ada6be32f3ed55dd4e6823951896f7deede` | `aece6eaf1ebf651da3be1918fe77cc001faea1d304b3187451f20c7a945688ab` |
| v0.94 | `3024329d941fe924743ee1eed77426b77f2e29b59b431473b7e4bb423d0ad478` | `15e46091d9ebeec300d90ac830956506a09d75ab878ed8b5154696d98792e142` | `57c1ecceb166161ce1084f50c9f4183732b6789de1e79253593b4f86607be4c3` | `62b6926fc4218aea3235c72a7e0f05969321d4a86503dce3ccc1dd56aee7f40a` | `02dc8f75f73a21c17698030fd532519148ad970f4e940a47ec351381f2e9d86f` |
| v0.93 | `ed6a79c530b46167fdde30d020fc42f6b4cf5153e73879ec5aaafbc140c4b2d2` | `580df05e1d2da0043a4206f204afd3b930d71a61ac77c2b53ce0d6c93d9c75fe` | `a1bd01075ba744f049dba5fe1c6c000cdaedc2f0080561fd0ed1050b9123c230` | `dceb2affd229e515889b4de6f46ceb0fa163c7e9924a67c319a58cd30b88fdfd` | `748d242eaedb7db7d5713307dcb4d2b72b702a89b1b0272b306db13ddb0d7b67` |
| v0.92 | `f423ce72da337c1c70d540b95c20318714efd34a149dafc59d68599288e37b78` | `ad022683c8c27ac8163c480ff717e587b88ab205b7adf967db3dbb580cc0d9e0` | `f7971adc89f06f9a734650153ec4c212186dd53931b08a522f556e1728441ba2` | `59d49600cf67e2d78cc29dbd32ee75a92d4df01863099d89bdbf4e2fa9f0e537` | `ae21cc85c803d4f55cf58fd48a12e437dad97497409fec5bea068f8befd8a6af` |
| v0.91 | `b12ccc62d7816721d8d9f00221760441d9374fc382032575dd4950222d14ca8b` | `4427a2247ba41cdc489bd031e213b836dc07e9c27ef2f25f64b79d0dece58a11` | `33b1e539d5f790c6539c7f04f42f56945e3475cefc601d6b61594df914369c88` | `e740b7037401512d3e53c1e0c0217b85c3dba437d87ab290a113086bedc87366` | `3447b739d4d233b97f2ec7b51750a958d5f448eaa558fddf1d81b4a0100fd3e5` |
| v0.90 | `80f6e2c553eca1a6d953e484c08fe0649fd435a04926616f856c79eb0f88d6ce` | `64e658cf3c920465cdc815cbcc7fde8e085922141bb52c98e50a4b6cb543188d` | `f7aedd11b421b245fc2569cfdeb64c74fcc0f6188013c175253a401229308b1c` | `15ad5f1bf449e8dc119168a08768552339c2361d0e10498641e262752a313e11` | `bed1f7cace0ff840b05e4d3fa01e716271100f54c5fe5bf3e83cfec2e13306b0` |
| v0.89 | `ecb36df2a6c7894e2968baa3bf68d610a8fdc4a302137807b7ffc7a14ff67786` | `6d526aaaed74a4584a4c6216a27b3e20b5b09d8e51e27fcfd991b16503f45a24` | `c151d605164d06e5543ec4a20357fd8719680ecebfdafe8e3637eb4b1d39ca61` | `ffb5b32ec75b9118fce1eb012ef812394fd3f53930f68aa2b0a30a9d2e7d071a` | `0e05595857c37517c515a9e43805725deefddfb0b3f9a95e8fb84fd03d439bd6` |
| v0.88 | `dfd9fa7bd373a72e1fe38abe722224592671a9ce510ff2a1598d70bc85d7898c` | `908ed863b98fd2ca5d8c39d844047ec72e22f7dca2d1de8baf8493a8d498d526` | `c78f5cfd8c4cca1a3704bf57770480b74fe856acdbd7397385cf53f11978adef` | `e39c84d0e30d5966138950197e85ec00a88465b286c494bece6f02a6b7011898` | `a7ba143bc0a3c03f1647a1c9dd0828d4be47d0c24a89c24a0ad0ba8fcaf15c05` |
| v0.87 | `7904da743cc1173cf7141d7182d5f14a0ab56fce8e4c8756e29f3915f62823d7` | `40f230f7075580540cd370e2e0cb8c63ccc5df0ff7b6dd5773efb7e1611944c0` | `405584222b47b2a91eb1f7da6c1d0ed813e85f45b1cdb190ae2010935fe09e7b` | `e63bd080797f49ceb6059f8ffd60cb06d4a8812e102a749325bd173f1f820746` | `838a5adcc6de8422d0786ea0ee9afa400822e81b4e63e65c2763ff8c6315cc09` |
| v0.86 | `b11fdeda17cbd6b522344d95a46fdcbc4f5b5a015c2f8403fe10b9d093e1c5ef` | `2508825cef612713b96519ef8e9744d27e6d4950153327362e7eb107a324c2a7` | `666bc90b846c5300ea5824e3c4c81ae635fd0cc50be90a0d6ae9dd542d47d3e5` | `0cd0c5962e42cb5cfdbedcd78459c35800e6b2d72897161177ce045169091abd` | `e7adfed3fbaa694cd3178c77dd6670c6a3e3921c8b3d22f025f90373af5678eb` |
| v0.85 | `60de67b1025c56ded2ee1c0c831c138c5f0f5dded10959609456d57c7957efb8` | `6ba9e63606298d9d76a8d6e7fbb622957a42f7264f2277166c242f2d703c1070` | `2d99371418b37c50be8c724054b803a975d60a4ecc84ec8054d0dabae15a4dc9` | `a2e7032f058965e3b9f1b16be5e2300de14ee38016a7fddd4b2d1674f3683cfa` | `a4b18086824ed7c7b2d5732f8f447b9545bfa69425d370a364e920406aa561ac` |
| v0.84 | `ed3e96a69617318e660cec61cc41738bc4cacd9e863408c4e4d1bb7eb32530ca` | `c93e50c49bacea96d01cf5a2b33c6ef031edc0bf534fdf999f6218fd9de457e5` | `66e8f74dd24d1f273580a8ae518c7165bc770a7b1aad560da64f7e1b6a8ff4e7` | `3fe65203526c05aed34a69168bc68501791cb72b6f8a439793f92a0f4ac4a8ef` | `016f176582aab27ed48bd7660c86e8929feaaa9a010a4545358e6453b4b6718c` |
| v0.83 | `2ca5171677f7dc7ba3e546bb7bf0c348b2414f2af39861ecbc0f566c71afeb42` | `2c7ed5b09bdf94762eee6738239df7d0301905baa8f9b220083133db36624fab` | `ea94cdcf488dc85fd2088febfcb2c82fb0910fd85275a891c0a5f95316295726` | `d58f8362165470bb99203113eb2edfc9513b36539b16daa8a3f783369470992c` | `1b9faa1614b98177dcfc8203d64e499345a8e44a290fb0fecdfa0268c191f39e` |
| v0.82 | `c2d600fc5692bdf8e205a05d784c78065aca1af43146ee23c760bdf74fc5a403` | `8a8b964d0a9652c6d4fb64828115a92840e48d18ce3f04e1d318f171d796fdd6` | `db04856ea719d713ae8e2df356156f6e64bfef2709a5a0b73b795017a8ecd330` | `3f8abec0b54fe5e8f0e786e8c6b6d61bb75f3e08126db8a9328fa0cb32a5f254` | `112b5bfe59e58636040f07d06a529ed6a5d5a42850a93d762cc8cd346463bc42` |
| v0.81 | `3f5441cff518757f0ae053d2ea0e4e96fd5c5901796a3b5ffbb6778891194761` | `d56bf14a00789529cb97953bfbffca52719686159e99cba651453557abdb84d3` | `f308710db4a00b37a52c210e3c257a088a2cc7378efd78f005897e9842f1c733` | `9ffa0894a3a9aef6ff541d0d6bddb4ce2632c3aa1ce788dffa7d3672e33e6be4` | `e0779b2501de61c55376f27eabc9e965af09a55c59aa3a83ba4383dd196dcc38` |
| v0.80 | `3feb248fe7767be0f364dd45bb39deae060e631c12061d22accf19e4e1becee0` | `b4c8d61d510b4d3aeb06681379ba133d9b019bd6d7ef92373241bb667302193d` | `8e1544b15b04e89965c48904c53c4b0f59130d4f21ede47ccbd688bc55d25086` | `58bc4f924c9f362bb6c61bef6f8f5e9c3bfcd37205d1709c9bfe3ab79b9cea4f` | `e0779b2501de61c55376f27eabc9e965af09a55c59aa3a83ba4383dd196dcc38` |
| v0.79 | `6e9b06da28270a000f67a42527e7ac7fd060832946ab75865f2cb9d6dfade57f` | `b470ab15d58902428f3a3a44b16c4fbb0e9640e68456c314db481c21411a38c2` | `bdb61afacafe959907723c9831371ce4c8812a8b9f3bddefc25ea74cc4793f7e` | `bb7a4b871fa3c6a0e2ecadde7865263779134c4753b8005324983100ba71d9d5` | `d4bc73566e01bda1d0d8f2cb65e7b1367ba2fb2924fc94c248e4907816469d76` |
| v0.78 | `2c8c3ebcda1817677532d263b2f0304b9a156265e15ba6b549b4799f1049d8ae` | `0b0a6ead2e64f406a375004508176301c833dcaa900154d6281a2d7460d0369e` | `9101d4690774a102a147f263c911ab598b7f096a470a473ce012815885cae087` | `834d66b6d1ae4ca87362a7f9c1e3ad0546d8b473c6dccde204d2af16909313e0` | `d4bc73566e01bda1d0d8f2cb65e7b1367ba2fb2924fc94c248e4907816469d76` |
| v0.77 | `97a327d96dd79f66e3a568229e0ada330c98a72d60dc5682cd7fe9ab1077417e` | `f29515dc397e93a23923d159eda2854d44841c59e0ef0d91b8fc1cd0472c8e30` | `d700341aaa23aaeba87e715ceb752ddf065d7f33abfe4d82788a83f3cfa28381` | `8dc13f272552b12f354b55d662488278e6823984e3114531945a571ad5209831` | `d4bc73566e01bda1d0d8f2cb65e7b1367ba2fb2924fc94c248e4907816469d76` |
| v0.76 | `cbaed87e3c64f1ad8aed15df1e4af0435d22a57aaf921d681a16f204a45163ac` | `fa961ab79d42e4f690a244dc1321ecbb57c39fad546abf215e030bf428b9c75d` | `9ec5aac07c5d3e565bd6230af1001fcea1dfbb880cd704d24b7023a2b1f4084a` | `160883a945fbd269721293cd7bcc6c9c92b7260e2acc424afa94ba268dd96ff4` | `d4bc73566e01bda1d0d8f2cb65e7b1367ba2fb2924fc94c248e4907816469d76` |
| v0.75 | `b2fe4b1f0290a5d585b29c531ba20d39c36a1fd8782a903668f6d3146117ab4b` | `da1dedb8a8892ab9c6dcc82cd8794b28bf3a2f3416c7fb86e118a1d772ab51ad` | `358a021ea50bdd445d13fd3552f7e94bcef0135dfac39503d202ab71ba615f12` | `bd2484dd7f412fb85061ba382319a43c24db2a355c1110d845935c5ce3ecccc2` | `d4bc73566e01bda1d0d8f2cb65e7b1367ba2fb2924fc94c248e4907816469d76` |
| v0.74 | `e16ae0356202f7d3a75a2b100a126bff6a9ed737ee62591cadb3be5db91f90a4` | `36b0f7b276d580ced2bf9f1bbbc766b60c6e01dd015ef80fa78ef3e67630b399` | `470dffc5e02a8000c7852fbcf5ef553147788c5d172bfa0e31eadefec66a1fda` | `92ea5fc799b4920c40257debde648c1879c53362285d7dfeef2d78b60bfb6de9` | `d4bc73566e01bda1d0d8f2cb65e7b1367ba2fb2924fc94c248e4907816469d76` |
| v0.73 | `c8ea421fc60476e9f235f51ba031f3783c86dee203a1a55604dcbca80cab8467` | `b94a08f1ed3c20b4389fedc6a2683df6ecdc6c23e74eb555523f4ec39a16f2b2` | `6bc6e720abbf5631db10954bbc917a56a20ff12c9b253e67f5fc48dd90cfb21c` | `2c89d4c629bc974fbc3767c5c53f7578f5ae1c17d500e607567877981f62e6dc` | `d4bc73566e01bda1d0d8f2cb65e7b1367ba2fb2924fc94c248e4907816469d76` |
| v0.72 | `7b0901bda716dc348dd6fc96cd2ca01af6e145bb1abaf901553c7ad7db16cb87` | `824e2d89b2863d7405066eecdb810defa5a43f4c7bab530c1ffd1965ef544410` | `78b3943a859c4a040dad84459696747a0badc17c3d37a4a1c871bd990b1887a5` | `17a580896ed65fca971cdf7ec443cbf8677ae244407781a861e251d007d337c2` | `d4bc73566e01bda1d0d8f2cb65e7b1367ba2fb2924fc94c248e4907816469d76` |
| v0.71 | `d0772733d9fb9f0bcc6413d57832afe3b954a8aae7ff01e38e03f4eee2ad8605` | `eda6a1fb0b4124e60ea676e327ed842e23831eda4f9e280f44bbe7d195a34e27` | `507379ee7f118e5f6282271de9f797067f1a4120b06405a42346cd1d12365c75` | `333108e8a1fdff399d605320c815679cca9b8019566e0153cf8b3b977a5a5e69` | `d4bc73566e01bda1d0d8f2cb65e7b1367ba2fb2924fc94c248e4907816469d76` |
| v0.70 | `3756c12c2be1cb19c86e2584d692a9487803b20716695d7f6d443547d717a25f` | `0e75fc2fdf9bfb39eb6145e1ccbe3a43fbc51a755a6c62487ee15a4bb8557fc8` | `f2609a4cadf22fde2514a3eff3cbd9cdc1790cfe0205dff2d3b9a8aadba3aa32` | `7454b306a9980edde07608448b3f23b034163bd066196da59876d64bafd129e0` | `d4bc73566e01bda1d0d8f2cb65e7b1367ba2fb2924fc94c248e4907816469d76` |

### What each hash covers

- `bundleSha256`: the `bundleSha256` field inside `build-manifest.json`.
- `buildManifestSha256`: exact bytes of `https://clasket.com/build-manifest.json`.
- `headersSha256`: exact bytes of the Cloudflare `_headers` file used for that release. That file is not served as a public URL. The live check compares the `Content-Security-Policy` response header instead.
- `cspSha256`: the `Content-Security-Policy` response header value, with surrounding whitespace removed and no trailing newline.
- `indexHtmlSha256`: body of `https://clasket.com/`.
- `appHtmlSha256`: body of `https://clasket.com/app`.
- `agentsHtmlSha256`: body of `https://clasket.com/agents`.
- `swJsSha256`: body of `https://clasket.com/sw.js`.

### Notes

- **v0.112** — OP Mainnet default & recommendation, /costs update, and non-custodial L2 ETH bridge
- **v0.111** — v0.111: H.264 framing-invariant AAD, ciphertext RBSP escaping and multi-slice AVCC fixes for Web/iOS video calls, unstripped SDP for web setLocalDescription, service worker cache clasket-shell-v65 (approved by Alex)
- **v0.110** — Waves 1-3 feature updates, optional Ethereum Mainnet enabled, and fixes for Web/iOS voice and video calls, including Safari AVCC H.264 video encryption. Service worker cache clasket-shell-v64.
- **v0.109** — Public Costs & Message Sizes guide at /costs and a summary on the landing page at /#costs, linked from the site navigation, FAQ, footer and in-app Help and About. Covers message size buckets with indicative MegaETH costs, off-chain encrypted attachments and voice notes, and voice/video calls with no per-minute gas. Service worker cache clasket-shell-v63.
- **v0.108** — v0.108: gasless UX, bundle readers, ENS & Universal Link invites, PQ screen sharing, disappearing messages, group pins, cross-device state sync
- **v0.107** — Fix WebKit video decrypt double-attach and pass negotiated video codec on initial video calls
- **v0.106** — Default production relayer URL to https://relayer.clasket.com so outgoing and incoming voice/video calls work without manual relayer setup
- **v0.105** — Hotfix for v0.104: the inline Next.js flight scripts are rejoined with semicolons and newlines instead of no separator, which had caused a syntax error that stopped the page hydrating; the post-build step now merges them itself and fails the build if any inline script has a JavaScript syntax error; service worker cache bumped to clasket-shell-v59 (reported by Alex)
- **v0.104** — Device linking fixes: Confirm link status and errors now show inside the Link a new device sheet; the encrypted sync blob is kept separately with Copy sync blob and Download sync file (clasket-device-sync.clasket-sync.txt); Join from pairing code gains Choose sync file; pairing countdown ticks live with an expired notice and New pairing code button; pairing code lifetime extended from 2 to 5 minutes (approved by Alex)
- **v0.103** — iOS Home Screen fix for swipe-left-and-hold message timestamps (native touch events) and a Clear button to dismiss stuck legacy undecryptable-message Resync banners
- **v0.102** — Blockscout explorer links for MegaETH and Apple-style swipe-left-and-hold to reveal exact message date and time
- **v0.101** — Update website title, headline, and group-call copy to include video calls
- **v0.100** — Chat-list swipe-right-and-hold peek and simplified mobile chat header
- **v0.99** — Initial video offer/answer with replaceTrack (no renegotiation glare), compact video SDP under relayer cap, serialized signalling with visible retry, portrait video stage and wrapping controls, Stats shows pc/ICE/signalling state
- **v0.98** — Fixes scrambled call audio (Safari audio decrypt transform was attached twice), starts video only after the call connects and tells the callee it is a video call, mutes remote video for iOS autoplay, supports AVCC H.264 frames, and adds a collapsed in-call Stats line with frame counters. Approved by Alex.
- **v0.97** — v0.97: fix call signalling HTTP 413 (videoPq bound by compact HMAC instead of a second SLH-DSA signature), add Video call buttons to DM and group chat headers, SAS word list completed to 256 words
- **v0.96** — PQ video Phase A + Phase C: fail-closed 1:1 PQ video, video key rotation, honest PQ video indicator, and 3-4 person mesh group video. Approved by Alex.
- **v0.94** — Unified line-icon UI pass: replaced mixed button emoji and symbols on the composer bar, chat header, and bottom tabs with one consistent line-icon set, keeping emoji for messages and reactions.
- **v0.93** — Voice call fix: tuneOpusSdp no longer inserts a blank line before a=ptime:20, so browsers accept the audio SDP offer and answer. Homepage unchanged.
- **v0.92** — Homepage and /agents now state plainly that Clasket is one shared on-chain network on MegaETH with no message server to deploy and no server silos, and that relayers are optional and pluggable: direct on-chain sends need no relayer, custom https:// relayers work via the Agent SDK or a self-hosted web build, and users or agents on different relayers still interoperate. Adds a sourced XMTP comparison note.
- **v0.91** — Homepage polish: Protocol + SDK framed as the communications infrastructure with Messenger as the flagship app; 2-agents + 1-human private-group preview; Enterprise & autonomous agents section; agent quickstart; deeper technical sections in collapsible details; sw cache clasket-shell-v45; minVersion v0.89
- **v0.90** — Website positioning copy: post-quantum encrypted messaging and voice for humans and AI agents, messages 100% on-chain, zero central message server; SDK 0.6.1; sw cache clasket-shell-v44; minVersion v0.89
- **v0.89** — Compact CSK2 sender-key shares (routine shares omit the ML-DSA-65 public key) and minVersion raised to v0.89 (approved by Alex)
- **v0.88** — Group PQ voice calls for 3-6 member groups and 1:1 PQ video calls (approved by Alex)
- **v0.87** — Background incoming-call Web Push, local call-log entries, verified ephemeral PQ forward secrecy, and negotiated 5-minute mid-call media key rotation (approved by Alex).
- **v0.86** — Smoother call audio: in-order frame encryption, earlier encryption setup, ringtone audio closed before mic, mobile Opus tuning; live call-quality pill (approved by Alex)
- **v0.85** — Maximum PQ call key fix: call offers also sealed to the contact's X-Wing-768 key so a device that lost its alg 4 secret (e.g. after key rotation) still rings; one-tap Fix keys button on the incoming call-error banner revokes stale on-chain keys and republishes local keys; rotateDeviceKey now keeps a fresh Maximum PQ key; /*.js served as application/javascript; charset=utf-8 without duplicate /call-crypto-worker.js Content-Type (approved by Alex)
- **v0.84** — Call offers now encrypt to the contact's newest active PQ key (fixes silent no-ring when older keyIds remain active, e.g. calls to Alex); dismissible incoming call-error notice when an offer can't be opened (key mismatch, signature failure, expired, signaling interrupted)
- **v0.83** — Sync hardening (5 upgrades: persisted pending sender-key packets, unlock KeyRegistry health check, post-update sync check, per-member Group Info sync status, low-gas <0.000015 ETH banner) + end-to-end optional SLH-DSA agent delegation certificates & badges
- **v0.82** — 1:1 PQ-E2EE voice calls (X-Wing + SFrame AES-256-GCM, Pi relayer signaling, Cloudflare TURN)
- **v0.81** — Agent delegation certificates in SDK 0.5.0, two-agents-plus-human demo, mobile header fix, Protocol → SDK → Messenger section, and website SDK references updated to v0.5.0
- **v0.80** — Service Worker cache bump to clasket-shell-v35 so phones drop the v0.79 application/octet-stream CSS cached by clasket-shell-v34; cacheFirst no longer serves or stores .css/.js responses with the wrong Content-Type. Keeps the v0.79 CSS Content-Type fix (15 Content-Type rules).
- **v0.79** — Unconditional CSK2 for groups up to 150 members (v61 peer-proof gate removed; pre-v60 distributions re-delivered with macKeys) and release-manifest minVersion v0.60 with blocking Update required screen. Header fix at 21:32:54 GMT (Worker v92): added /*.css -> text/css; charset=utf-8 and /release-manifest.json -> application/json, which the v0.79 upload had stored as application/octet-stream
- **v0.78** — Admin Resync group keys, admin sender-key request replies, and admin Sender Key re-delivery after a pairwise reset also send the current group metadata (name, members, admins, epoch) as a same-epoch private_group_update; same-epoch catch-up applies only from a verified admin with a strictly newer metadata timestamp, silently updates the title and roster, and restores a group missing locally.
- **v0.77** — Sync fixes: handshakes and group wraps target the newest active peer key; a newer signed lower-epoch handshake from a peer that reset is adopted and group Sender Keys are re-queued; in-app Update available banner checks the release manifest.
- **v0.76** — Homepage refresh: plain-English humans + AI agents hero, sandbox-first CTAs, human and AI agent product preview, 4-step message flow, everyday benefits, Under the hood architecture, Security & Verification section, comparison framing
- **v0.75** — Main site and /agents updated to @clasket/agent-sdk v0.4.0 (opt-in Maximum PQ ML-KEM-1024 + X25519); /agents overview now covers 1:1 direct chats and private groups
- **v0.74** — Opt-in pinned no-expiry relayer group wrap blobs (CGEB1) and updated website/help docs
- **v0.73** — Opt-in ML-KEM-1024 + X25519 hybrid KEM and sign-once on-chain group epoch wraps (CGEW1)
- **v0.72** — DM sync reliability fix: undecrypted DMs are stored durably instead of dropped after 120 seconds, the sync cursor waits until a failed DM is saved, and Chat info gains Resync messages.
- **v0.71** — On-chain gas optimizations: compact private-group payloads, finer padding buckets, and a throttled post-quantum ratchet on MegaETH.
- **v0.70** — Smooth photo zoom and pan, and version renumbering from v69 to the dotted v0.70 format.

## Verify the live site

One command, from a clone of this repository:

```bash
git clone https://github.com/clasket/agent-sdk.git && cd agent-sdk/web-releases && ./verify-live.sh
```

Or download just this folder's files and run the script beside them:

```bash
mkdir -p clasket-web-releases && cd clasket-web-releases && \
  curl -fsSLO https://raw.githubusercontent.com/clasket/agent-sdk/main/web-releases/releases.json && \
  curl -fsSLO https://raw.githubusercontent.com/clasket/agent-sdk/main/web-releases/releases.json.sig && \
  curl -fsSLO https://raw.githubusercontent.com/clasket/agent-sdk/main/web-releases/release-signing-key.pub && \
  curl -fsSLO https://raw.githubusercontent.com/clasket/agent-sdk/main/web-releases/verify-live.sh && \
  chmod +x verify-live.sh && ./verify-live.sh
```

The script checks the signature, then fetches the live `build-manifest.json`, `/`, `/app`, `/agents`, `/sw.js`, and the live `Content-Security-Policy` header, and compares them with the latest entry. It exits 0 only when every check matches.

Needs `bash`, `curl`, `openssl` with Ed25519 support, `python3`, and `sha256sum` or `shasum`.

```json
{
  "checks": {
    "locked_offline_release_build": "PASS",
    "selfcheck": "14/14",
    "fresh_current_binding": "PASS",
    "mspartan_tests": 53,
    "new_projection_properties": 6,
    "program_free_scenarios": 3,
    "direct_residual_values_rejected_each_scenario": 14,
    "new_exact_component_id_and_point_changes_rejected_each_scenario": 5
  },
  "scenarios": [
    {
      "name": "native-hot6",
      "requested": 8192,
      "retired": 27,
      "padded_rows": 32,
      "commitment_geometry_removed": false,
      "virtual_value_tables_erased": [
        "Pc",
        "Rdv",
        "RamWa",
        "RamWv",
        "StateIn",
        "StateOut"
      ],
      "all_direct_residuals": 14,
      "value_rejections": 14,
      "explicit_component_label_rejections": 5,
      "explicit_component_point_rejections": 5,
      "source_and_abi_scope": "current source witness; other C3 stages omitted from lower proof; program-free replay, no OS file denial claim"
    },
    {
      "name": "native-wide",
      "requested": 8192,
      "retired": 331,
      "padded_rows": 512,
      "commitment_geometry_removed": false,
      "virtual_value_tables_erased": [
        "Pc",
        "Rdv",
        "RamWa",
        "RamWv",
        "StateIn",
        "StateOut"
      ],
      "all_direct_residuals": 14,
      "value_rejections": 14,
      "explicit_component_label_rejections": 5,
      "explicit_component_point_rejections": 5,
      "source_and_abi_scope": "current source witness; other C3 stages omitted from lower proof; program-free replay, no OS file denial claim"
    },
    {
      "name": "native-entry",
      "requested": 8192,
      "retired": 32,
      "padded_rows": 64,
      "commitment_geometry_removed": false,
      "virtual_value_tables_erased": [
        "Pc",
        "Rdv",
        "RamWa",
        "RamWv",
        "StateIn",
        "StateOut"
      ],
      "all_direct_residuals": 14,
      "value_rejections": 14,
      "explicit_component_label_rejections": 5,
      "explicit_component_point_rejections": 5,
      "source_and_abi_scope": "current source witness; other C3 stages omitted from lower proof; program-free replay, no OS file denial claim"
    }
  ],
  "proof_files": {
    "native-hot6": {
      "artifacts/prover-rate/d/virtual/advance/native-hot6/input.bin": {
        "sha256": "630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd",
        "bytes": 32
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/preprocess.log": {
        "sha256": "337aa7fa464d6f0155229e0c13d2e344614e3a415fa6bada2c7a3e0887eb1de9",
        "bytes": 280
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/vk.bin": {
        "sha256": "55687ec109273f7e99c02c20d0600342420feef4b9f0f8d451407bb664fd4ae0",
        "bytes": 155
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/prove.log": {
        "sha256": "264bccddf6cadb599896d42e2fe1f5260ede1acde7b8b9e95b522f13db690620",
        "bytes": 23586
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/proof.bin": {
        "sha256": "fb0f20a8f014c6505756ad17cd0e67dc5f895bc956d2887c18985ffb36bacd0b",
        "bytes": 416176
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/public.json": {
        "sha256": "148c235d96ab50b2e9ce69509eb12a91a8e1bc149d2aa90af160c5591b65b5d5",
        "bytes": 187
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/honest.log": {
        "sha256": "1b654d2e3b3013b0adeb696893c491f8627577230ac1d09b13a9b099a6c6f612",
        "bytes": 2639
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/proof-flip-0.bin": {
        "sha256": "44a216547dc112798e62e4d05deb45bcc646a008c5630393b6728d0df55456d3",
        "bytes": 416176
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/proof-flip-0.log": {
        "sha256": "aba021f74f316db798712b1be2cfe445d097095ae0f386e4a5356a048abb350c",
        "bytes": 75
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/proof-flip-138725.bin": {
        "sha256": "0053167391740a2e8ecb35f2f08c4f3f598807f41e0c0fe19e8fbf9a65adbf48",
        "bytes": 416176
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/proof-flip-138725.log": {
        "sha256": "ad0c6250d80270be8d31b957001ea06eabd064c2f7d521773f23f09316107b89",
        "bytes": 276
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/proof-flip-208088.bin": {
        "sha256": "a38c9c9ac4d9f36a369ea3e6051410dc737f263283583d9ce7ec60cd238bee89",
        "bytes": 416176
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/proof-flip-208088.log": {
        "sha256": "5579be5c8003dfdfe008305441152026fdc4c113d44da96709ffe839139b1548",
        "bytes": 1097
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/proof-flip-416175.bin": {
        "sha256": "d4a3fd68847810a4f82f547f187aa11e3fca64766fd9e7b637c76a30b0f5d342",
        "bytes": 416176
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/proof-flip-416175.log": {
        "sha256": "89965a1416a3a26d76be2c77e3bf9e361d7fa191d024a818bdae35d8b10b1284",
        "bytes": 2663
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/public-input.json": {
        "sha256": "1378252194043e4792f1c5c7d4e8ebfa19bc9eba5ac0799c45b33985e8d9795d",
        "bytes": 186
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/public-input.log": {
        "sha256": "d8e3623fe75009db4bf31380191b8d64fb63bab800c0bb56ee8ebb1ff704710d",
        "bytes": 133
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/public-output.json": {
        "sha256": "84dca1bcf42158b31fee10e44b429a64ea021dd57c919767177875336d68c762",
        "bytes": 186
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/public-output.log": {
        "sha256": "fee0b419f631d989ccbe7795c931846b7357af04c982122ecb9829af7afdb0c5",
        "bytes": 133
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/other-key-preprocess.log": {
        "sha256": "c6cd768741ec854bca93695ada5a6171138ae85485aca82b980e640b2f79d940",
        "bytes": 280
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/other-vk.bin": {
        "sha256": "f32a07bb6c2034a4025282bff26395142724e773f255fbcf2edcc4bdb223b76e",
        "bytes": 155
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/other-key.log": {
        "sha256": "ede7944777c17aee90c12853052434f4021cf0ebd1fb64e21071461d09d4f6d0",
        "bytes": 85
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/request-8191.log": {
        "sha256": "b335a9242fa67225a49c489a4025dac43b40721c3d343fed0df8ca3bc7fc0669",
        "bytes": 120
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/request-8193.log": {
        "sha256": "198b132ece0a97f624104295a7d98f9faf9d2baf9e64589c71d807af343d0d55",
        "bytes": 120
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/receipt.json": {
        "sha256": "ea88f10848a9b8fd70f28dc96a815040fc286901ba1afc0b506d7ef4f48b5cf2",
        "bytes": 14812
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/proof.bin.store-consumer": {
        "sha256": "ace0ae175d6f740be5eacf122c355737c62a2df3a3fb45b19b0010f0402628a4",
        "bytes": 2816
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/proof.bin.pc-consumer": {
        "sha256": "8b1b52363933d945a7aa50ce8643b41a497d7f501ed44fe066f1e3ef37b04915",
        "bytes": 1088
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/proof.bin.rdv-consumer": {
        "sha256": "61e0baecb703fafb6ee0a7dcbb0ac2b54d605ab40df3425134f11dad7a76d378",
        "bytes": 1472
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/proof.bin.lower-pcs": {
        "sha256": "c09dd58f93a9ac8d7c4dd4e29e40e99cd8a90ab891e9a8a19623a921ae7c4d81",
        "bytes": 147884
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/native-projection": {
        "sha256": "8d7e958e8ba36e37db1bd144e8a2c53395064a2c2c0eca6cf151e9815e61e35e",
        "bytes": 7240952
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/proof.bin.ram_wa-consumer": {
        "sha256": "2245be58f56cbb6e8ff06fcff8927c05314314c1c5a88b3f224ff0f60b566327",
        "bytes": 1472
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/proof.bin.lower-vs": {
        "sha256": "07b9774d92993f80f6335169235c25f37108b3e6f9416afb5a259127ab092f57",
        "bytes": 7828
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/proof.bin.lower-consumers": {
        "sha256": "03692e0819fc173cbbff200f9b47cade972f8e5a3d7367f7cc1b584f089d520c",
        "bytes": 9048
      },
      "artifacts/prover-rate/d/virtual/advance/native-hot6/proof.bin.residual-statements.json": {
        "sha256": "88459803c009da21a61c05fb9dd79f89718d191525fe28a0a3f57694f1e730ba",
        "bytes": 21345
      }
    },
    "native-wide": {
      "artifacts/prover-rate/d/virtual/advance/native-wide/input.bin": {
        "sha256": "630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd",
        "bytes": 32
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/preprocess.log": {
        "sha256": "39645ffea1e4149db620d0fbdd4b9a038130bdd5f43504ef94fbed0a567f7cbd",
        "bytes": 282
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/vk.bin": {
        "sha256": "caa9bc144083655b06ac906d16fffb7330673fd1f3e014e2e1f73a61aa9a0c0a",
        "bytes": 155
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/prove.log": {
        "sha256": "70b0d4e5403787f0cb47990513c6da6164ce4a16f8d88267698be2beabb004f4",
        "bytes": 28691
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/proof.bin": {
        "sha256": "631d1a057a4fe999dc50542ca2e9230f9757b05d512db2f2ca9c8eb7637b6135",
        "bytes": 835768
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/public.json": {
        "sha256": "c425cfff2a0179e7f63eae22e58c3e9b0a6c62ec738308706b8cae9ff94be1a7",
        "bytes": 251
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/honest.log": {
        "sha256": "89a2d2a68ff8ebf1f89ff3214b35b45eef3f572902d5eb936fb5d59f086a702f",
        "bytes": 2639
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/proof-flip-0.bin": {
        "sha256": "f65d07721e5405103953236cb048370a5d26ed3a70fd275e6685ede8bcc681bb",
        "bytes": 835768
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/proof-flip-0.log": {
        "sha256": "fba8f302b69ac8c38dcf6ad7a76015186730788ff1f80164a5d51233b6cea605",
        "bytes": 75
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/proof-flip-278589.bin": {
        "sha256": "c873ce6d71340a03714bfc2c44cb9860e061892403f62bc6cd8129192e96ad1f",
        "bytes": 835768
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/proof-flip-278589.log": {
        "sha256": "c09d76bb146c164253d745bd978053ffbc4317062824cf603e1a084c53ccf818",
        "bytes": 1097
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/proof-flip-417884.bin": {
        "sha256": "c2c4be87470f6e59d6d3a5215679ae39138bbee46036483f0f28bcdd2579437d",
        "bytes": 835768
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/proof-flip-417884.log": {
        "sha256": "46ae885e51bcdc8bf7cc18f5cd4c14a82f3716d8f48efc8dcb34b28322239684",
        "bytes": 1097
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/proof-flip-835767.bin": {
        "sha256": "fc2dcd98eec0d526aad8cee0a7853c18a6062c5d4a868b593715fcde519b00e8",
        "bytes": 835768
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/proof-flip-835767.log": {
        "sha256": "5eb3d79afe8cf66fc8d8ca1ddbc811de14503fe963d294c99d61aeae82e0eeda",
        "bytes": 2663
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/public-input.json": {
        "sha256": "2905a5e4129d9f82d2d5ecc2a2008f4a64bcfce620ba42caacce728db582c251",
        "bytes": 250
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/public-input.log": {
        "sha256": "333212549e0a79b70d3cc87f2af613e057bd93a9224e39c8f8c6c29920ce924b",
        "bytes": 133
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/public-output.json": {
        "sha256": "bd7e21059709c0c17815a81c9f6d96578cd774c9b8d0f74b34aa58b71f01eea2",
        "bytes": 250
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/public-output.log": {
        "sha256": "eb984157f5fdbb10cc36838a60d2f95e140674af044a3e034a479d56c65f99dc",
        "bytes": 134
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/other-key-preprocess.log": {
        "sha256": "d9e203b034d0a96b3f30302fc90038333fcdca95159fbf7fbdc18bc839f91a8b",
        "bytes": 280
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/other-vk.bin": {
        "sha256": "f32a07bb6c2034a4025282bff26395142724e773f255fbcf2edcc4bdb223b76e",
        "bytes": 155
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/other-key.log": {
        "sha256": "ede7944777c17aee90c12853052434f4021cf0ebd1fb64e21071461d09d4f6d0",
        "bytes": 85
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/request-8191.log": {
        "sha256": "246a2500f95e8c42b4c463a3711ef016b878d5b33fa8e1befebcd476016bcc6e",
        "bytes": 120
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/request-8193.log": {
        "sha256": "65517f1f92648b6b24b327172d6a8ff1a29ea3496ea41968289fd3642f50e0ef",
        "bytes": 120
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/receipt.json": {
        "sha256": "cb741a32d93db5de95f6e83dfef6d28b9e55b1fec04f90ad2ae2ac4e7e2ae529",
        "bytes": 14864
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/proof.bin.store-consumer": {
        "sha256": "294ef6350f26b146d4c58db680945bed580c55db79d77c46b786a8d33536e0ef",
        "bytes": 3968
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/proof.bin.pc-consumer": {
        "sha256": "fb039068edf4b2852898bf3cd8fea9369af20b7189e3064b4eb74ff5334ff203",
        "bytes": 1472
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/proof.bin.rdv-consumer": {
        "sha256": "59cce76d6040215e86465666de4c770a0cafac5ae4450ec4e4841865216572eb",
        "bytes": 1984
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/proof.bin.lower-pcs": {
        "sha256": "d020afb56aaba090ee834af635be08e7221f92d0425ec42ea1f38bc18f078fd0",
        "bytes": 226252
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/native-projection": {
        "sha256": "8d7e958e8ba36e37db1bd144e8a2c53395064a2c2c0eca6cf151e9815e61e35e",
        "bytes": 7240952
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/proof.bin.ram_wa-consumer": {
        "sha256": "3e0895f20b44052b589a8af06d044bb74ff2a60ad66d864bf620f88fe48a829e",
        "bytes": 1984
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/proof.bin.lower-vs": {
        "sha256": "2411acd9559fc23da2ec4e4dfca4d9645c87b3d5be49ba6baf9f2476c85b8457",
        "bytes": 8852
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/proof.bin.lower-consumers": {
        "sha256": "fd96860d975bd6b476dbfbb9da706c0dba884a6bacf502f81e6516e3d7ab23c9",
        "bytes": 12376
      },
      "artifacts/prover-rate/d/virtual/advance/native-wide/proof.bin.residual-statements.json": {
        "sha256": "f0c0ba1026de845b9e040a1cf4da06de0580db15b83bc3eef91c59e31038422e",
        "bytes": 25097
      }
    },
    "native-entry": {
      "artifacts/prover-rate/d/virtual/advance/native-entry/input.bin": {
        "sha256": "630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd",
        "bytes": 32
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/preprocess.log": {
        "sha256": "b498aadd49149a9fdfabcfa3b2bb71d32938d4d33ea34e8599d003b72af57d7f",
        "bytes": 280
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/vk.bin": {
        "sha256": "369a5423033a124d449b6ce25b2aa4ffa229e25d4bce4f6b65e030b67c888719",
        "bytes": 155
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/prove.log": {
        "sha256": "bd5cbe9535a606c147c004d64492e683e0f6803cd779d68d2e0cfc8414889cec",
        "bytes": 23873
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/proof.bin": {
        "sha256": "d9f77ce45dc65e3288998b4413ae1f4115ac2847d306b6f057eafb43453a4907",
        "bytes": 441844
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/public.json": {
        "sha256": "1b0e951be5bdf53139dc08aa5db930050d0d3e90cf735e13fc34940cd91df191",
        "bytes": 187
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/honest.log": {
        "sha256": "e93028e76b845246b764a372e3976f85171f55501769b2a51f5da26b402b8e0e",
        "bytes": 2639
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/proof-flip-0.bin": {
        "sha256": "40eb27d0e19febfaa87ab6754cf5a0a8f9ed74b05125f9a97496bb773ca523df",
        "bytes": 441844
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/proof-flip-0.log": {
        "sha256": "38783648edff80d7ebc23d8deca2ac83f8d003d02195b5b9e53ed170ed262fc1",
        "bytes": 75
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/proof-flip-147281.bin": {
        "sha256": "6e5567418925b2d4aba437cddb900fa4b0c73fd9ead37e28cdf7ddb942558f2a",
        "bytes": 441844
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/proof-flip-147281.log": {
        "sha256": "de4a298936a7ad9160225820797e897580057ca19af51cc0c6a8371ae17b1a47",
        "bytes": 276
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/proof-flip-220922.bin": {
        "sha256": "f75f5f4c82bce47bf1382a3149b005c65c8f7b4fe38ea8283770ffecabf986fc",
        "bytes": 441844
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/proof-flip-220922.log": {
        "sha256": "d467ed25b44ccd5c90bdef4257708d9c4cc07b00000e1e9395e0ba3b6f69ac36",
        "bytes": 1097
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/proof-flip-441843.bin": {
        "sha256": "768b1a3095774b4dddf757546b36b759cb55a6f588fb10b658d52c45ce51b172",
        "bytes": 441844
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/proof-flip-441843.log": {
        "sha256": "f1c021d0b1eb87884bd7f1244768ef3c61332bf321f7bea4fdbe3a5648f9f0fa",
        "bytes": 2663
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/public-input.json": {
        "sha256": "78b01294955efee36a7f2f9daad5bdcdc3bc80f46256a2ab911ed975bfd3a12b",
        "bytes": 186
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/public-input.log": {
        "sha256": "400a9bc7dd8be609fb473b02688c4ce7a80c52ee3d5e9bba6ee25179aed7c9ac",
        "bytes": 133
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/public-output.json": {
        "sha256": "431dd89f89f0ce617ea8c8a5aa7d77903ed17c4ce200d695b549614e83f12544",
        "bytes": 186
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/public-output.log": {
        "sha256": "d206ab6775529d1a96fc68f9875805cff61654c829bddc6d114f1849ba1d568c",
        "bytes": 133
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/other-key-preprocess.log": {
        "sha256": "68250c82e0e7ab24239ec00396d1dd12f831ab392ca97cb0839959e8ffd70314",
        "bytes": 280
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/other-vk.bin": {
        "sha256": "f32a07bb6c2034a4025282bff26395142724e773f255fbcf2edcc4bdb223b76e",
        "bytes": 155
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/other-key.log": {
        "sha256": "ede7944777c17aee90c12853052434f4021cf0ebd1fb64e21071461d09d4f6d0",
        "bytes": 85
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/request-8191.log": {
        "sha256": "fdabba12db7e145c8bd7f42c0d7e7a470578b1bc06caf9d58e476e33e4aed584",
        "bytes": 120
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/request-8193.log": {
        "sha256": "b45c13c0e889de1fcec2f2b94ad55724a53df8bb1ba5cb846bbabe92e25c9d67",
        "bytes": 120
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/receipt.json": {
        "sha256": "567369f2f2a84610cb370503ec85498688b2f5f4ba68d2b53189934d0968fbb7",
        "bytes": 14891
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/proof.bin.store-consumer": {
        "sha256": "7bd046c12802801377e738e2fbb42dc85569e7a323aa1e815066a320626b0677",
        "bytes": 3104
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/proof.bin.pc-consumer": {
        "sha256": "f3d50b1952708aeb6523740fb7479aaf380798c3b0d75a73bf2d1abe5b74f5b4",
        "bytes": 1184
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/proof.bin.rdv-consumer": {
        "sha256": "9244562994dd64b69370858d858c9477938ef2340583116f8cb0accf76065156",
        "bytes": 1600
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/proof.bin.lower-vs": {
        "sha256": "b746c0501fe8e2350415966923a20c446f725a0c197cf9489f98cdbf2e7c1968",
        "bytes": 8092
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/proof.bin.lower-consumers": {
        "sha256": "766954f5eeb83cf92f9d5c4a7bfa06d7d7ae4ece113ba59c7ec554fb03390ad7",
        "bytes": 9880
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/native-projection": {
        "sha256": "8d7e958e8ba36e37db1bd144e8a2c53395064a2c2c0eca6cf151e9815e61e35e",
        "bytes": 7240952
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/proof.bin.ram_wa-consumer": {
        "sha256": "b7987d619cd94c02ca945b9bc0236c41543288e8a132116fc3b8b9f87ac1fbe5",
        "bytes": 1600
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/proof.bin.residual-statements.json": {
        "sha256": "dfcd9e87bed57e184f91b202049981f47e4bb539ad4d0b8e45d4b628c615b3f1",
        "bytes": 22283
      },
      "artifacts/prover-rate/d/virtual/advance/native-entry/proof.bin.lower-pcs": {
        "sha256": "277788623bb7062811bdb44656b8c213a91000141ee123ded61c5ec212e61a72",
        "bytes": 203820
      }
    }
  },
  "source_sha256": {
    "crates/mspartan/src/consumer.rs": "d859743e5baaa7e5ed7cebc4179d7bbcb933688558d18195d5630a14aa2a682f",
    "crates/mspartan/src/projection_consumer.rs": "ac804a923fc2ba02f9f761cbca5610efd9085f2cbc876495e71468967be8d0dc",
    "crates/mspartan/src/store_consumer.rs": "1c3f002aaae2701742fd28071ff4ca6f55447cebd538ccea0c3db82f9ce9a0c4",
    "crates/mspartan/src/lib.rs": "46949873d787c19e16aa5f9918b8ad813bd3f3dd2ddfdc2c9dde49da5a02d079",
    "crates/mspartan/tests/projection_consumers.rs": "ffd3f9b75df2092eb0adb336619d2a92539618b74d98ba522b8855d8eb4614ce",
    "artifacts/prover-rate/d/virtual/advance/native-projection.rs": "11a51854e1c13df1d9eb6533f829d7a3208c999394b32a944d977fab8a96554d",
    "artifacts/prover-rate/d/virtual/advance/root-registry.rs": "b9ff1070c3ec99242b6d1955d6f9d3c43cf2bc8d087377f12f943e8cd2649445",
    "artifacts/prover-rate/d/virtual/advance/root-c3-projection-registry.patch": "b09dc5b2d88589ec29e30f74aeadb48953e4e7e210f084923d26b1bf967c9e63",
    "artifacts/prover-rate/d/virtual/advance/root-pcs-exact-residual.patch": "ce9d0e7b8bd0da66a84ce70797e6d245e8619aef1d2980d7b983dc50cb7f0ce3",
    "artifacts/prover-rate/d/virtual/advance/make-pcs-adapter.py": "274783c06c6440b6aec6e228e448abbf7e49cfb0301acb3cb05aaf13ab535938",
    "artifacts/prover-rate/d/virtual/advance/pcs-adapter.rs": "685117421c5b1665081549858b8032133228afc4cf9c23cba9624fd951662ff2",
    "artifacts/prover-rate/d/virtual/advance/rerun-advance.py": "fbfab8b67f293517cebeded4504c01126c596edbcfaa6d56e72136caa5a6b40e"
  },
  "commands": [
    {
      "label": "build",
      "argv": [
        "cargo",
        "build",
        "--release",
        "--offline",
        "--locked"
      ],
      "exit": 0,
      "wall_seconds": 0.1574338259997603,
      "log_sha256": "389957196367fd68405b4b907df818f4be3cdf080fc229e38712be132813c050"
    },
    {
      "label": "selfcheck",
      "argv": [
        "bash",
        "scripts/selfcheck.sh"
      ],
      "exit": 0,
      "wall_seconds": 4.400666399000329,
      "log_sha256": "a098bb2c890b2beb1083f32838e9a0343dea7c95c786477b187003ff79ccee3a"
    },
    {
      "label": "mspartan",
      "argv": [
        "cargo",
        "test",
        "--release",
        "--offline",
        "--locked",
        "-p",
        "mspartan"
      ],
      "exit": 0,
      "wall_seconds": 3.4028078240007744,
      "log_sha256": "d72b90e6bf28b86fc5fd2b5000f5bb115cf0428e1fda24238ccbf0127a2700b4"
    },
    {
      "label": "binding",
      "argv": [
        "python3",
        "scripts/check-current-binding.py",
        "--out",
        "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/advance/replay-check/binding"
      ],
      "exit": 0,
      "wall_seconds": 3.528499773998192,
      "log_sha256": "c793a436f922919339c24f79e8cf3f19bc047dbe8efdcefe984234f259070e4f"
    },
    {
      "label": "wide-controls",
      "argv": [
        "python3",
        "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/check-store-native.py",
        "--out",
        "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/advance/replay-check/wide",
        "--program",
        "guests/wide/w-store-parity.elf"
      ],
      "exit": 0,
      "wall_seconds": 2.936254057000042,
      "log_sha256": "056a4a188424ac6720b49e0aaa2628f83a5fe59f8f279d35360dc9e8eff190ab"
    },
    {
      "label": "wide-reductions",
      "argv": [
        "bash",
        "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/advance/run-native-projection.sh",
        "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/advance/replay-check/wide",
        "guests/wide/w-store-parity.elf"
      ],
      "exit": 0,
      "wall_seconds": 4.493193717997201,
      "log_sha256": "546ab9c5ca8ad50d29827c9fc23c0eeaed83b0c67d2c1d035ec4de1f4aaec49a"
    },
    {
      "label": "wide-program-free",
      "argv": [
        "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/advance/replay-check/wide/native-projection",
        "--verify-lower",
        "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/advance/replay-check/wide/input.bin",
        "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/advance/replay-check/wide/vk.bin",
        "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/advance/replay-check/wide/proof.bin",
        "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/advance/replay-check/wide/public.json"
      ],
      "exit": 0,
      "wall_seconds": 0.05741825500081177,
      "log_sha256": "07cd3d4e49e04e1d87126b5a40089e5418cf37321c56048407f4c80b0ff4d564"
    },
    {
      "label": "entry-controls",
      "argv": [
        "python3",
        "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/check-store-native.py",
        "--out",
        "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/advance/replay-check/entry",
        "--program",
        "guests/fresh/fresh-entry-mid.elf"
      ],
      "exit": 0,
      "wall_seconds": 1.3578765769998427,
      "log_sha256": "805b5e630c84b83de59e27102829e93812ace49b861d7fad2cfb36fafeef1226"
    },
    {
      "label": "entry-reductions",
      "argv": [
        "bash",
        "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/advance/run-native-projection.sh",
        "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/advance/replay-check/entry",
        "guests/fresh/fresh-entry-mid.elf"
      ],
      "exit": 0,
      "wall_seconds": 4.0987550579993695,
      "log_sha256": "23b2e0ae7ca090ee40a0c00bfeb7170c40b92801f8daa734f7a1b9f5abe5a875"
    },
    {
      "label": "entry-program-free",
      "argv": [
        "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/advance/replay-check/entry/native-projection",
        "--verify-lower",
        "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/advance/replay-check/entry/input.bin",
        "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/advance/replay-check/entry/vk.bin",
        "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/advance/replay-check/entry/proof.bin",
        "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/advance/replay-check/entry/public.json"
      ],
      "exit": 0,
      "wall_seconds": 0.030578484998841304,
      "log_sha256": "07cd3d4e49e04e1d87126b5a40089e5418cf37321c56048407f4c80b0ff4d564"
    },
    {
      "label": "root-c3-projection-registry.patch",
      "argv": [
        "git",
        "apply",
        "--check",
        "artifacts/prover-rate/d/virtual/advance/root-c3-projection-registry.patch"
      ],
      "exit": 0
    },
    {
      "label": "root-pcs-exact-residual.patch",
      "argv": [
        "git",
        "apply",
        "--check",
        "artifacts/prover-rate/d/virtual/advance/root-pcs-exact-residual.patch"
      ],
      "exit": 0
    }
  ],
  "limits": {
    "full_plan": "MissingConsumer(1):Fetch; also Rs1v/Rs2v/RamR/ShiftOut Pending",
    "established_bits": 0,
    "all_required_gaps": "OPEN",
    "c309bb08b9af": "OPEN",
    "savings": "NOT ESTABLISHED",
    "rate_gain": "NOT ESTABLISHED",
    "production_C3": "UNCHANGED",
    "production_PCS": "UNCHANGED"
  }
}
```

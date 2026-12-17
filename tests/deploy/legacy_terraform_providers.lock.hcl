# Provider hashes for the unsupported legacy node modules (ADR-0076), checked by tests/deploy/test_legacy_terraform_node_images.py.
# Made with `terraform providers lock -platform=linux_amd64 -platform=darwin_arm64` (registry-signed packages).

provider "registry.terraform.io/digitalocean/digitalocean" {
  version     = "2.111.0"
  constraints = "~> 2.34"
  hashes = [
    "h1:3kMBFN/CnhChjoVGAzHfREOCJJLZgVyJqA7qI3iZ3eA=",
    "h1:rKRqj+i7ND6J45wW4vXk7o7c8kMK6lz5o2pGSNyHxs4=",
    "zh:01a166e4120abe05c9e44cd2dc32d4046a72192220a3676b1952341f97d9cdbe",
    "zh:0b7b523bdb1fce4c5a8dba59359b15e36f1084922beccfdcfb32071540f30051",
    "zh:0d00f15f45671689a9f6125d06868beeea4f37762c403d8f3f4a1e6124379b02",
    "zh:1bf14db38fafba18b20988d3e35f7ace6086c31f1d403cbbe49e9c356926903e",
    "zh:231a7f6e4284aab4d44227237b15f669d8900f013633063d80945adf3d5a5197",
    "zh:30104cb5bee85b0f33eeda0689c3f4ba91d42c724287d89471c31cb7ee0b8a10",
    "zh:32fbbc943f07ff40fc10dec07689b81c0a895a44e47292f3aaa4ef38bef5b13d",
    "zh:527249e16399f67ee098033c79c4492aee5c14e8ce8471ec67cac90b4e847481",
    "zh:798661f047dc6e9fe7fb2e72dab3b06897e61165fc026e713521015a6b348495",
    "zh:8a743c6b546290bec837eef95497d01c303a871f91fe2fa42816b09e7731b244",
    "zh:9dea328a8414daee434db685b99fb5b8c619d1966226a7f490e69d842077a6f3",
    "zh:a1337dc72db2bfd0df3ba185d2b4c4980d123addcc62ac9122c5711fab484f15",
    "zh:b4c12e6b77412a6df219da6f23defc60882a4dc9e1e16ffaa5b72321b4fca988",
    "zh:bf57b906548445fca28723071041b98cb2adf3fee7baf210f85a20b6b0724a7d",
    "zh:c8026a889f28c31f5ba0c25bead69cf1ecf7f3efe27c0072ef7252c3257e0d9c",
    "zh:dad47970896140bfdf9cc74bbab243749450018fd30bcdc156dbe072cbb55377",
  ]
}

provider "registry.terraform.io/linode/linode" {
  version     = "2.41.2"
  constraints = "~> 2.12"
  hashes = [
    "h1:GZjEpAHVD35fcAdrOzIC2TLDJPgg5TjnxSuoOqw/GnQ=",
    "h1:YPbIgTBSViRtAkFi6rYSpMQqcUOVqS2eSLCzXfhPFYU=",
    "zh:04b3e099349777d46c23242b1b217577c00a22a8a282759b0ea10f39fbe5295e",
    "zh:24b6a94a309c6887a5e0080cd1c389874c93e35013774c30648d8d6f871cccf7",
    "zh:522e2ca78c4c96cdfd96982acaca8f5d1886cc14cdb0d2355dfa6b0a9d12a19c",
    "zh:590de3a70478c991d403ed8159c401d864927b3e62ac37aaec2e8a3c557f4c8a",
    "zh:6534425a180d9962170b6a9b4f0c80a755d1ef9a9b4b5458fd979a0524e27fd0",
    "zh:a0143448cf3f8f03ced3d8f64b58ce862da096d2af76a60b5918dc9179a495e6",
    "zh:b593fe9f060e413a304de88ada4a22d9937549b1df0d4fe86d6c205bc2df5ece",
    "zh:c05503fad80e9e83283a04d063b36cec0e5b573ce9ebc3be4977728ae4fe6f45",
    "zh:d06165ad07b60507b72197b83499d565588a7c3dcae1563dbf7d1512878e5cd8",
    "zh:e5ff60aed05b8cd5fc8b39f5a05fe5b9657dd8b78bcee940d3b594eb15c52fd7",
    "zh:ed1ffe36c000df9116dfde52f6b0994c2af39d8836e1d9ee1bed07f6cc502552",
    "zh:ed86e977142f90b5be547efe61d5ff4042c234816e67c0e5a7e252c5fba7e357",
    "zh:eda5a32dd2dd3fea914d28daee0b56201785026a989c7f3541e38d0782277683",
    "zh:ee9d3f51b28d0d44a30f91462ad94371bd64210d050fec5765f1c8dafc9ee35d",
  ]
}

provider "registry.terraform.io/vultr/vultr" {
  version     = "2.34.1"
  constraints = "~> 2.19"
  hashes = [
    "h1:+2aNdkM4ewWKJi//R6BvG7Zr9m1ChPMIoJg3NkauK/M=",
    "h1:ffcyKhmPk0yRBTzLmAcm+5t4ZyWAtLzuyLwjgLOBSXo=",
    "zh:02f5c01787a76b1bc356de6153d1275fa24da9ba91d10ba55bf3ca7cb6f96b98",
    "zh:080498837e34df5a51c57219af20f7b014fb351d102d3bbf129c7384b88d7ccb",
    "zh:482e982c14cd41caf66e3c36cdb0b956ca6a0a49a836ce4e9391d7be3ba1f01e",
    "zh:5b9a986617e77c5daa6e29d1b7daffaca33f63a05e2f40fec991ed53da62461d",
    "zh:5d9f85d313052dfc479c657ad7df18500dfb815a963dcf2a72d8c903fca91391",
    "zh:5f10c71e054c06ab981a8c4c706fa3bcf44b58a14c7eae919f5b10c84b21398d",
    "zh:72f37d9fe25f05fac8752665fa170c811eb6afeeb2152882dffd3cce07a116fa",
    "zh:8979077dc1adeb2887f88eda4890bdee3154ffd39cb11108601775924d880cb9",
    "zh:90175abed287a9bf2c029815062e8e6450cbf0b09021e904f9f5a35f981fae39",
    "zh:afb5ae1d8aefffc74ff9c9abe6fd09cd55cf6bad5fac3935d88c861a664cc06c",
    "zh:cd823bf78f9bebe7cec84d4784749ea5866e11e061d482e5841be6ffdad4b145",
    "zh:e8eca857def56181a56d915609e75a9556988aeb26526ca4de8aca4c96e812ef",
    "zh:f74283b529f8a8acc38793a3ab820555da666738eab1cc231f219b1a6e35c098",
    "zh:f78a6158fb634f0954e6e33f3473c67a7189b447f1da08da166593a1e31e0beb",
    "zh:fa6e8c3a1a4f01b9e0713ad16f04a9c8183314a8c17ccc793c93859f99ba56ab",
  ]
}

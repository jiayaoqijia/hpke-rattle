// Copyright 2026 The hpke-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// The test vectors of appendix A.1 and A.2 of RFC 9180: DHKEM(X25519, HKDF-SHA256) and HKDF-SHA256 with AES-128-GCM
// and with ChaCha20Poly1305, in each of the four modes. Each gives the keys, enc, the ciphertexts of messages 0, 1 and
// 255, and three exported values.

use crate::api::*;

pub struct Vector {
    pub name: &'static str,
    pub mode: u8,
    pub aead: u8,
    pub ikm_e: &'static str,
    pub ikm_r: &'static str,
    pub ikm_s: &'static str,
    pub pk_s: &'static str,
    pub enc: &'static str,
    pub pk_r: &'static str,
    pub sk_r: &'static str,
    pub sk_s: &'static str,
    pub ct: [&'static str; 3],
    pub exported: [&'static str; 3],
}

pub const VECTORS: [Vector; 8] = [
    Vector {
        name: "A.1.1",
        mode: 0,
        aead: 1,
        ikm_e: "7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234",
        ikm_r: "6db9df30aa07dd42ee5e8181afdb977e538f5e1fec8a06223f33f7013e525037",
        ikm_s: "",
        pk_s: "",
        enc: "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
        pk_r: "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d",
        sk_r: "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8",
        sk_s: "",
        ct: [
            "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a",
            "af2d7e9ac9ae7e270f46ba1f975be53c09f8d875bdc8535458c2494e8a6eab251c03d0c22a56b8ca42c2063b84",
            "7175db9717964058640a3a11fb9007941a5d1757fda1a6935c805c21af32505bf106deefec4a49ac38d71c9e0a",
        ],
        exported: [
            "3853fe2b4035195a573ffc53856e77058e15d9ea064de3e59f4961d0095250ee",
            "2e8f0b54673c7029649d4eb9d5e33bf1872cf76d623ff164ac185da9e88c21a5",
            "e9e43065102c3836401bed8c3c3c75ae46be1639869391d62c61f1ec7af54931",
        ],
    },
    Vector {
        name: "A.1.2",
        mode: 1,
        aead: 1,
        ikm_e: "78628c354e46f3e169bd231be7b2ff1c77aa302460a26dbfa15515684c00130b",
        ikm_r: "d4a09d09f575fef425905d2ab396c1449141463f698f8efdb7accfaff8995098",
        ikm_s: "",
        pk_s: "",
        enc: "0ad0950d9fb9588e59690b74f1237ecdf1d775cd60be2eca57af5a4b0471c91b",
        pk_r: "9fed7e8c17387560e92cc6462a68049657246a09bfa8ade7aefe589672016366",
        sk_r: "c5eb01eb457fe6c6f57577c5413b931550a162c71a03ac8d196babbd4e5ce0fd",
        sk_s: "",
        ct: [
            "e52c6fed7f758d0cf7145689f21bc1be6ec9ea097fef4e959440012f4feb73fb611b946199e681f4cfc34db8ea",
            "49f3b19b28a9ea9f43e8c71204c00d4a490ee7f61387b6719db765e948123b45b61633ef059ba22cd62437c8ba",
            "55f84b030b7f7197f7d7d552365b6b932df5ec1abacd30241cb4bc4ccea27bd2b518766adfa0fb1b71170e9392",
        ],
        exported: [
            "dff17af354c8b41673567db6259fd6029967b4e1aad13023c2ae5df8f4f43bf6",
            "6a847261d8207fe596befb52928463881ab493da345b10e1dcc645e3b94e2d95",
            "8aff52b45a1be3a734bc7a41e20b4e055ad4c4d22104b0c20285a7c4302401cd",
        ],
    },
    Vector {
        name: "A.1.3",
        mode: 2,
        aead: 1,
        ikm_e: "6e6d8f200ea2fb20c30b003a8b4f433d2f4ed4c2658d5bc8ce2fef718059c9f7",
        ikm_r: "f1d4a30a4cef8d6d4e3b016e6fd3799ea057db4f345472ed302a67ce1c20cdec",
        ikm_s: "94b020ce91d73fca4649006c7e7329a67b40c55e9e93cc907d282bbbff386f58",
        pk_s: "8b0c70873dc5aecb7f9ee4e62406a397b350e57012be45cf53b7105ae731790b",
        enc: "23fb952571a14a25e3d678140cd0e5eb47a0961bb18afcf85896e5453c312e76",
        pk_r: "1632d5c2f71c2b38d0a8fcc359355200caa8b1ffdf28618080466c909cb69b2e",
        sk_r: "fdea67cf831f1ca98d8e27b1f6abeb5b7745e9d35348b80fa407ff6958f9137e",
        sk_s: "dc4a146313cce60a278a5323d321f051c5707e9c45ba21a3479fecdf76fc69dd",
        ct: [
            "5fd92cc9d46dbf8943e72a07e42f363ed5f721212cd90bcfd072bfd9f44e06b80fd17824947496e21b680c141b",
            "d3736bb256c19bfa93d79e8f80b7971262cb7c887e35c26370cfed62254369a1b52e3d505b79dd699f002bc8ed",
            "55d53d85fe4d9e1e97903101eab0b4865ef20cef28765a47f840ff99625b7d69dee927df1defa66a036fc58ff2",
        ],
        exported: [
            "28c70088017d70c896a8420f04702c5a321d9cbf0279fba899b59e51bac72c85",
            "25dfc004b0892be1888c3914977aa9c9bbaf2c7471708a49e1195af48a6f29ce",
            "5a0131813abc9a522cad678eb6bafaabc43389934adb8097d23c5ff68059eb64",
        ],
    },
    Vector {
        name: "A.1.4",
        mode: 3,
        aead: 1,
        ikm_e: "4303619085a20ebcf18edd22782952b8a7161e1dbae6e46e143a52a96127cf84",
        ikm_r: "4b16221f3b269a88e207270b5e1de28cb01f847841b344b8314d6a622fe5ee90",
        ikm_s: "62f77dcf5df0dd7eac54eac9f654f426d4161ec850cc65c54f8b65d2e0b4e345",
        pk_s: "2bfb2eb18fcad1af0e4f99142a1c474ae74e21b9425fc5c589382c69b50cc57e",
        enc: "820818d3c23993492cc5623ab437a48a0a7ca3e9639c140fe1e33811eb844b7c",
        pk_r: "1d11a3cd247ae48e901939659bd4d79b6b959e1f3e7d66663fbc9412dd4e0976",
        sk_r: "cb29a95649dc5656c2d054c1aa0d3df0493155e9d5da6d7e344ed8b6a64a9423",
        sk_s: "fc1c87d2f3832adb178b431fce2ac77c7ca2fd680f3406c77b5ecdf818b119f4",
        ct: [
            "a84c64df1e11d8fd11450039d4fe64ff0c8a99fca0bd72c2d4c3e0400bc14a40f27e45e141a24001697737533e",
            "4d19303b848f424fc3c3beca249b2c6de0a34083b8e909b6aa4c3688505c05ffe0c8f57a0a4c5ab9da127435d9",
            "576d39dd2d4cc77d1a14a51d5c5f9d5e77586c3d8d2ab33bdec6379e28ce5c502f0b1cbd09047cf9eb9269bb52",
        ],
        exported: [
            "08f7e20644bb9b8af54ad66d2067457c5f9fcb2a23d9f6cb4445c0797b330067",
            "52e51ff7d436557ced5265ff8b94ce69cf7583f49cdb374e6aad801fc063b010",
            "a30c20370c026bbea4dca51cb63761695132d342bae33a6a11527d3e7679436d",
        ],
    },
    Vector {
        name: "A.2.1",
        mode: 0,
        aead: 3,
        ikm_e: "909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b",
        ikm_r: "1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df",
        ikm_s: "",
        pk_s: "",
        enc: "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
        pk_r: "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a",
        sk_r: "8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb",
        sk_s: "",
        ct: [
            "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28",
            "6b53c051e4199c518de79594e1c4ab18b96f081549d45ce015be002090bb119e85285337cc95ba5f59992dc98c",
            "18ab939d63ddec9f6ac2b60d61d36a7375d2070c9b683861110757062c52b8880a5f6b3936da9cd6c23ef2a95c",
        ],
        exported: [
            "4bbd6243b8bb54cec311fac9df81841b6fd61f56538a775e7c80a9f40160606e",
            "8c1df14732580e5501b00f82b10a1647b40713191b7c1240ac80e2b68808ba69",
            "5acb09211139c43b3090489a9da433e8a30ee7188ba8b0a9a1ccf0c229283e53",
        ],
    },
    Vector {
        name: "A.2.2",
        mode: 1,
        aead: 3,
        ikm_e: "35706a0b09fb26fb45c39c2f5079c709c7cf98e43afa973f14d88ece7e29c2e3",
        ikm_r: "26b923eade72941c8a85b09986cdfa3f1296852261adedc52d58d2930269812b",
        ikm_s: "",
        pk_s: "",
        enc: "2261299c3f40a9afc133b969a97f05e95be2c514e54f3de26cbe5644ac735b04",
        pk_r: "13640af826b722fc04feaa4de2f28fbd5ecc03623b317834e7ff4120dbe73062",
        sk_r: "77d114e0212be51cb1d76fa99dd41cfd4d0166b08caa09074430a6c59ef17879",
        sk_s: "",
        ct: [
            "4a177f9c0d6f15cfdf533fb65bf84aecdc6ab16b8b85b4cf65a370e07fc1d78d28fb073214525276f4a89608ff",
            "5c3cabae2f0b3e124d8d864c116fd8f20f3f56fda988c3573b40b09997fd6c769e77c8eda6cda4f947f5b704a8",
            "2414d0788e4bc39a59a26d7bd5d78e111c317d44c37bd5a4c2a1235f2ddc2085c487d406490e75210c958724a7",
        ],
        exported: [
            "813c1bfc516c99076ae0f466671f0ba5ff244a41699f7b2417e4c59d46d39f40",
            "2745cf3d5bb65c333658732954ee7af49eb895ce77f8022873a62a13c94cb4e1",
            "ad40e3ae14f21c99bfdebc20ae14ab86f4ca2dc9a4799d200f43a25f99fa78ae",
        ],
    },
    Vector {
        name: "A.2.3",
        mode: 2,
        aead: 3,
        ikm_e: "938d3daa5a8904540bc24f48ae90eed3f4f7f11839560597b55e7c9598c996c0",
        ikm_r: "64835d5ee64aa7aad57c6f2e4f758f7696617f8829e70bc9ac7a5ef95d1c756c",
        ikm_s: "9d8f94537d5a3ddef71234c0baedfad4ca6861634d0b94c3007fed557ad17df6",
        pk_s: "f0f4f9e96c54aeed3f323de8534fffd7e0577e4ce269896716bcb95643c8712b",
        enc: "f7674cc8cd7baa5872d1f33dbaffe3314239f6197ddf5ded1746760bfc847e0e",
        pk_r: "1a478716d63cb2e16786ee93004486dc151e988b34b475043d3e0175bdb01c44",
        sk_r: "3ca22a6d1cda1bb9480949ec5329d3bf0b080ca4c45879c95eddb55c70b80b82",
        sk_s: "2def0cb58ffcf83d1062dd085c8aceca7f4c0c3fd05912d847b61f3e54121f05",
        ct: [
            "ab1a13c9d4f01a87ec3440dbd756e2677bd2ecf9df0ce7ed73869b98e00c09be111cb9fdf077347aeb88e61bdf",
            "3265c7807ffff7fdace21659a2c6ccffee52a26d270c76468ed74202a65478bfaedfff9c2b7634e24f10b71016",
            "652e597ba20f3d9241cda61f33937298b1169e6adf72974bbe454297502eb4be132e1c5064702fc165c2ddbde8",
        ],
        exported: [
            "070cffafd89b67b7f0eeb800235303a223e6ff9d1e774dce8eac585c8688c872",
            "2852e728568d40ddb0edde284d36a4359c56558bb2fb8837cd3d92e46a3a14a8",
            "1df39dc5dd60edcbf5f9ae804e15ada66e885b28ed7929116f768369a3f950ee",
        ],
    },
    Vector {
        name: "A.2.4",
        mode: 3,
        aead: 3,
        ikm_e: "49d6eac8c6c558c953a0a252929a818745bb08cd3d29e15f9f5db5eb2e7d4b84",
        ikm_r: "f3304ddcf15848488271f12b75ecaf72301faabf6ad283654a14c398832eb184",
        ikm_s: "20ade1d5203de1aadfb261c4700b6432e260d0d317be6ebbb8d7fffb1f86ad9d",
        pk_s: "3ac5bd4dd66ff9f2740bef0d6ccb66daa77bff7849d7895182b07fb74d087c45",
        enc: "656a2e00dc9990fd189e6e473459392df556e9a2758754a09db3f51179a3fc02",
        pk_r: "a5099431c35c491ec62ca91df1525d6349cb8aa170c51f9581f8627be6334851",
        sk_r: "7b36a42822e75bf3362dfabbe474b3016236408becb83b859a6909e22803cb0c",
        sk_s: "90761c5b0a7ef0985ed66687ad708b921d9803d51637c8d1cb72d03ed0f64418",
        ct: [
            "9aa52e29274fc6172e38a4461361d2342585d3aeec67fb3b721ecd63f059577c7fe886be0ede01456ebc67d597",
            "59460bacdbe7a920ef2806a74937d5a691d6d5062d7daafcad7db7e4d8c649adffe575c1889c5c2e3a49af8e3e",
            "4d4c462f7b9b637eaf1f4e15e325b7bc629c0af6e3073422c86064cc3c98cff87300f054fd56dd57dc34358beb",
        ],
        exported: [
            "c23ebd4e7a0ad06a5dddf779f65004ce9481069ce0f0e6dd51a04539ddcbd5cd",
            "ed7ff5ca40a3d84561067ebc8e01702bc36cf1eb99d42a92004642b9dfaadd37",
            "d3bae066aa8da27d527d85c040f7dd6ccb60221c902ee36a82f70bcd62a60ee4",
        ],
    },
];


// "Ode on a Grecian Urn", "Beauty is truth, truth beauty", "Ennyn Durin aran Moria" and the PSK of the RFC
const INFO: &str = "4f6465206f6e2061204772656369616e2055726e";
const PT: &str = "4265617574792069732074727574682c20747275746820626561757479";
const PSK: &str = "0247fd33b913760fa1fa51e1892d9f307fbe65eb171e8132c2af18555a738b82";
const PSK_ID: &str = "456e6e796e20447572696e206172616e204d6f726961";

pub fn hex(text: &str) -> Vec<u8> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < b.len() {
        out.push(digit(b[i]) * 16 + digit(b[i + 1]));
        i += 2;
    }
    out
}

fn digit(c: u8) -> u8 {
    if c <= b'9' { c - b'0' } else { c - b'a' + 10 }
}

fn array(text: &str) -> [u8; 32] {
    let v = hex(text);
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = v[i];
        i += 1;
    }
    out
}

fn same_secret(sk: &Sk, text: &str) -> bool {
    match sk_from(&hex(text)) {
        Ok(other) => sk_bytes(sk) == sk_bytes(&other),
        Err(_) => false,
    }
}

// Whether HPKE gives what the vector says.
fn check<A: Aead>(v: &Vector) -> bool {
    let mut good = true;
    let (sk_r, pk_r) = derive(&hex(v.ikm_r));
    // The RFC gives the private keys before they are clamped, and both crates keep them clamped.
    good &= same_secret(&sk_r, v.sk_r) && pk_bytes(&pk_r).to_vec() == hex(v.pk_r);
    let psk = if v.mode == 1 || v.mode == 3 { hex(PSK) } else { Vec::new() };
    let psk_id = if v.mode == 1 || v.mode == 3 { hex(PSK_ID) } else { Vec::new() };
    let pair = if v.mode >= 2 { Some(derive(&hex(v.ikm_s))) } else { None };
    if let Some((sk_s, pk_s)) = &pair {
        good &= same_secret(sk_s, v.sk_s) && pk_bytes(pk_s).to_vec() == hex(v.pk_s);
    }
    let keys = match &pair {
        Some((sk_s, pk_s)) => Some((sk_s, pk_s)),
        None => None,
    };
    let sender_pk = match &pair {
        Some((_, pk_s)) => Some(pk_s),
        None => None,
    };
    let mut rng = Fixed { bytes: array(v.ikm_e) };
    let info = hex(INFO);
    let pt = hex(PT);
    match sender::<A>(v.mode, &psk, &psk_id, keys, &pk_r, &info, &mut rng) {
        Err(_) => return false,
        Ok((enc, mut s)) => {
            good &= enc_bytes(&enc).to_vec() == hex(v.enc);
            let mut r = match receiver::<A>(v.mode, &psk, &psk_id, sender_pk, &sk_r, &enc, &info) {
                Ok(r) => r,
                Err(_) => return false,
            };
            let mut seq = 0;
            while seq < 256 {
                let mut aad = b"Count-".to_vec();
                let mut digits = Vec::new();
                let mut n = seq;
                loop {
                    digits.push(b'0' + (n % 10) as u8);
                    n /= 10;
                    if n == 0 {
                        break;
                    }
                }
                while let Some(d) = digits.pop() {
                    aad.push(d);
                }
                let ct = match s.seal(&pt, &aad) {
                    Ok(ct) => ct,
                    Err(_) => return false,
                };
                let at = if seq == 0 { 0 } else if seq == 1 { 1 } else { 2 };
                if seq == 0 || seq == 1 || seq == 255 {
                    good &= ct == hex(v.ct[at]);
                }
                match r.open(&ct, &aad) {
                    Ok(back) => good &= back == pt,
                    Err(_) => return false,
                }
                seq += 1;
            }
            let contexts = [Vec::new(), vec![0u8], b"TestContext".to_vec()];
            let mut i = 0;
            while i < 3 {
                let mut out_s = [0u8; 32];
                let mut out_r = [0u8; 32];
                good &= s.export(&contexts[i], &mut out_s).is_ok() && r.export(&contexts[i], &mut out_r).is_ok();
                good &= out_s.to_vec() == hex(v.exported[i]) && out_r.to_vec() == hex(v.exported[i]);
                i += 1;
            }
        }
    }
    good
}

// The number of vectors that pass, and of those that fail, naming each that fails.
pub fn check_all() -> (u64, u64) {
    let mut passed = 0;
    let mut failed = 0;
    for v in VECTORS.iter() {
        let good = if v.aead == 1 { check::<AesGcm128>(v) } else { check::<ChaCha20Poly1305>(v) };
        if good {
            passed += 1;
        } else {
            failed += 1;
            println!("wrong: RFC 9180 {}", v.name);
        }
    }
    (passed, failed)
}

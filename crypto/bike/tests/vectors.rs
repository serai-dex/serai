use bike::{
  Parameters, DecapsulationKey, EncapsulationKeyBytes, Encapsulation, EncapsulationBytes, Bike128,
  Bike192, Bike256,
};

// The vectors were sourced from https://bikesuite.org/files/v5.2/KAT.2024.10.10.1.zip
const BIKE128_VECTORS: &str = include_str!("./vectors/PQCkemKAT_BIKE_3146.rsp");
const BIKE192_VECTORS: &str = include_str!("./vectors/PQCkemKAT_BIKE_6230.rsp");
const BIKE256_VECTORS: &str = include_str!("./vectors/PQCkemKAT_BIKE_10308.rsp");

struct AesCtrDrbg {
  key: [u8; 32],
  ctr: [u8; 16],
}
impl AesCtrDrbg {
  fn raw_output<const N: usize>(&mut self) -> [u8; N] {
    let mut output = [0; N];
    {
      let mut output = output.as_mut_slice();
      while !output.is_empty() {
        {
          let mut carry = true;
          for j in (0 .. 16).rev() {
            let sum;
            (sum, carry) = self.ctr[j].carrying_add(0, carry);
            self.ctr[j] = sum;
          }
        }

        use aes::cipher::{KeyInit as _, BlockCipherEncrypt as _};
        let mut block = self.ctr;
        aes::Aes256Enc::new((&self.key).into()).encrypt_block((&mut block).into());

        let len = output.len().min(block.len());
        let dst = output.split_off_mut(.. len).unwrap();
        dst.copy_from_slice(&block[.. len]);
      }
    }
    output
  }

  fn reseed(&mut self, mut seed: [u8; 48]) {
    for (b, k) in seed.iter_mut().zip(self.raw_output::<48>()) {
      *b ^= k;
    }
    self.key.copy_from_slice(&seed[.. 32]);
    self.ctr.copy_from_slice(&seed[32 ..]);
  }

  fn sample<const N: usize>(&mut self) -> [u8; N] {
    let output = self.raw_output::<N>();
    self.reseed([0; 48]);
    output
  }

  fn new(seed: [u8; 48]) -> Self {
    let mut result = Self { key: [0; 32], ctr: [0; 16] };
    result.reseed(seed);
    result
  }
}

fn test<P: Parameters>(vectors: &'static str) -> u8 {
  let mut vectors = vectors.split("\n\n");
  assert!(vectors.next().unwrap().starts_with("# BIKE"));

  let mut seeds = [0u8; 48];
  for i in 0 .. 48 {
    seeds[usize::from(i)] = i;
  }
  let mut seeds = AesCtrDrbg::new(seeds);

  let mut count = 0;
  for vector in vectors {
    if vector.is_empty() {
      break;
    }
    count += 1;
    println!("Vector: {count}");

    let mut vector = vector.split('\n');
    assert!(vector.next().unwrap().starts_with("count ="));

    let seed = {
      let mut seed = vector.next().unwrap().split(" = ");
      assert_eq!(seed.next().unwrap(), "seed");
      let seed = seed.next().unwrap();
      let mut seed_bytes = [0u8; 48];
      base16ct::upper::decode(seed, &mut seed_bytes).unwrap();
      seed_bytes
    };
    assert_eq!(seed, seeds.sample::<48>());
    let seed = AesCtrDrbg::new(seed).sample::<64>();

    let encapsulation_key = {
      let mut encapsulation_key = vector.next().unwrap().split(" = ");
      assert_eq!(encapsulation_key.next().unwrap(), "pk");
      let encapsulation_key = encapsulation_key.next().unwrap();
      let mut encapsulation_key_bytes = EncapsulationKeyBytes::<P, false>::default();
      base16ct::upper::decode(encapsulation_key, encapsulation_key_bytes.as_mut()).unwrap();
      encapsulation_key_bytes
    };

    let mut decapsulation_key = vector.next().unwrap().split(" = ");
    assert_eq!(decapsulation_key.next().unwrap(), "sk");

    let encapsulation = {
      let mut encapsulation = vector.next().unwrap().split(" = ");
      assert_eq!(encapsulation.next().unwrap(), "ct");
      let encapsulation = encapsulation.next().unwrap();
      let mut encapsulation_bytes = EncapsulationBytes::<P, false>::default();
      base16ct::upper::decode(encapsulation, encapsulation_bytes.as_mut()).unwrap();
      Encapsulation::<P>::from_bytes(&encapsulation_bytes).unwrap()
    };

    let shared_secret = {
      let mut shared_secret = vector.next().unwrap().split(" = ");
      assert_eq!(shared_secret.next().unwrap(), "ss");
      let shared_secret = shared_secret.next().unwrap();
      let mut shared_secret_bytes = [0u8; 32];
      base16ct::upper::decode(shared_secret, &mut shared_secret_bytes).unwrap();
      shared_secret_bytes
    };

    let (decapsulation_key, our_encapsulation_key) = DecapsulationKey::new(&seed.into());
    assert_eq!(our_encapsulation_key.to_bytes().as_ref(), encapsulation_key.as_ref());
    assert_eq!(<[u8; 32]>::from(*decapsulation_key.decapsulate(encapsulation)), shared_secret);
  }
  count
}

#[test]
fn vectors() {
  assert_eq!(test::<Bike128>(BIKE128_VECTORS), 100);
  assert_eq!(test::<Bike192>(BIKE192_VECTORS), 100);
  assert_eq!(test::<Bike256>(BIKE256_VECTORS), 100);
}

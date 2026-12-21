import { hash, verify } from "../password.c";
import { print } from "ziran";

function check(value: boolean, message: string): void {
  if (!value) {
    throw new Error(message);
  }
}

async function rejects(work: Promise<unknown>): Promise<void> {
  let rejected = false;
  try {
    await work;
  } catch {
    rejected = true;
  }
  check(rejected, "expected rejection");
}

async function main(): Promise<void> {
  // Public synthetic fixture produced with libsodium 1.0.18, not an account.
  const password = new Uint8Array([
    112, 117, 98, 108, 105, 99, 32, 102, 105, 120, 116, 117, 114, 101, 32, 240, 159,
    152, 128
  ]);
  const fixture =
    "$argon2id$v=19$m=64,t=2,p=1$AAECAwQFBgcICQoLDA0ODw$xWUM9I8daKPS8QkzzroLbTfUxpKxo2c6V3uUIfNJ0o0";
  check(await verify(password, fixture), "libsodium PHC verification");
  check(!(await verify([1, 2, 3], fixture)), "wrong password");
  const options = { memoryKiB: 64, passes: 2, lanes: 1, length: 32 };
  const encoded = await hash(password, options);
  check(await verify(password, encoded), "hash round-trip");
  check(encoded !== (await hash(password, options)), "fresh salt");
  check(password[0] === 112 && password[18] === 128, "caller retains bytes");
  print("HASH:" + encoded);
  const profile = await hash(password, {
    memoryKiB: 65536,
    passes: 2,
    lanes: 1,
    length: 32
  });
  check(await verify(password, profile), "64 MiB interactive profile");
  print("PROFILE:" + profile);
  const maximum = new Uint8Array(1024);
  maximum.fill(171);
  check(await verify(maximum, await hash(maximum, options)), "1024 bytes");
  check(await verify([], await hash([], options)), "empty bytes");
  await rejects(hash(new Uint8Array(1025), options));
  await rejects(hash([1.5], options));
  await rejects(hash([-1], options));
  await rejects(hash([256], options));
  await rejects(hash([], { ...options, memoryKiB: 7 }));
  await rejects(verify(password, fixture.replace("v=19", "v=16")));
  await rejects(verify(password, fixture.replace("m=64", "m=064")));
  await rejects(verify(password, fixture.replace("m=64", "m=65537")));
  await rejects(verify(password, fixture + "="));
  await rejects(verify(password, fixture.slice(0, -1) + "1"));
  print("PASS:argon2id/password");
}

main().catch((error) => {
  throw error;
});

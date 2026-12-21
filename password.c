/* PHC framing and asynchronous composition of the existing Argon2id provider.
 * No password normalization, application policy or hash algorithm lives here. */
#include <math.h>
#include <stddef.h>
#include <ziran_value.h>

static zx_value methods;

static zx_value text(const char *value) {
  return zxv_string(value);
}

static zx_value get(zx_value value, const char *key) {
  return zxv_get(value, text(key));
}

static void set(zx_value value, const char *key, zx_value member) {
  zxv_set(value, text(key), member);
}

static zx_value at(zx_value value, double index) {
  return zxv_get(value, zxv_number(index));
}

static void fail(const char *message) {
  zxv_throw(zxv_error(text(message)));
}

static int integer(zx_value value, double minimum, double maximum) {
  double number = zxv_is_number(value) ? zxv_as_number(value) : -1;
  return number >= minimum && number <= maximum && floor(number) == number;
}

static void wipe(zx_value value) {
  if (zxv_is_array(value)) {
    for (double i = 0; i < zxv_length(value); i++) {
      zxv_set(value, zxv_number(i), zxv_number(0));
    }
  }
}

static zx_value buffer(zx_value value, const char *encoding) {
  return zxv_call2(zxv_import("ziran/bytes/buffer.c", "zx_buffer_from"), value,
                   text(encoding));
}

static zx_value base64(zx_value bytes) {
  zx_value owned = buffer(bytes, "utf8");
  zx_value encoded = zxv_method1(owned, "toString", text("base64"));
  zxv_method1(owned, "fill", zxv_number(0));
  double length = zxv_length(encoded);
  while (length && zxv_char_code(encoded, length - 1) == '=') {
    length--;
  }
  return zxv_method2(encoded, "slice", zxv_number(0), zxv_number(length));
}

static zx_value unbase64(zx_value encoded, double minimum, double maximum) {
  if (!zxv_is_string(encoded) || zxv_length(encoded) > 86 ||
      ((size_t)zxv_length(encoded) % 4) == 1) {
    fail("Invalid Argon2id PHC encoding");
  }
  for (double i = 0; i < zxv_length(encoded); i++) {
    unsigned c = (unsigned)zxv_char_code(encoded, i);
    if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
          c == '+' || c == '/')) {
      fail("Invalid Argon2id PHC encoding");
    }
  }
  zx_value owned = buffer(encoded, "base64"), bytes = zxv_array();
  double length = zxv_length(owned);
  for (double i = 0; i < length; i++) {
    zxv_set(bytes, zxv_number(i), at(owned, i));
  }
  zxv_method1(owned, "fill", zxv_number(0));
  if (length < minimum || length > maximum || !zxv_equal(base64(bytes), encoded)) {
    wipe(bytes);
    fail("Invalid Argon2id PHC encoding");
  }
  return bytes;
}

static int options_valid(zx_value options) {
  zx_value memory = get(options, "memoryKiB"), passes = get(options, "passes");
  zx_value lanes = get(options, "lanes"), length = get(options, "length");
  return integer(lanes, 1, 4) && integer(memory, zxv_as_number(lanes) * 8, 65536) &&
         integer(passes, 1, 10) &&
         zxv_as_number(memory) * zxv_as_number(passes) <= 196608 &&
         integer(length, 16, 64);
}

static zx_value decimal(zx_value field, const char *prefix) {
  zx_value head = text(prefix);
  if (!zxv_truth(zxv_method1(field, "startsWith", head))) {
    fail("Invalid Argon2id PHC parameters");
  }
  zx_value digits = zxv_method1(
      field, "slice", zxv_length(head) ? zxv_number(zxv_length(head)) : zxv_number(0));
  if (!zxv_length(digits) || zxv_length(digits) > 6 ||
      zxv_char_code(digits, 0) == '0') {
    fail("Invalid Argon2id PHC parameters");
  }
  double number = 0;
  for (double i = 0; i < zxv_length(digits); i++) {
    unsigned c = (unsigned)zxv_char_code(digits, i);
    if (c < '0' || c > '9') {
      fail("Invalid Argon2id PHC parameters");
    }
    number = number * 10 + c - '0';
  }
  return zxv_number(number);
}

static zx_value parse(zx_value encoded) {
  if (!zxv_is_string(encoded) || zxv_length(encoded) > 512) {
    fail("Invalid Argon2id PHC encoding");
  }
  zx_value fields = zxv_method1(encoded, "split", text("$"));
  if (zxv_length(fields) != 6 || zxv_length(at(fields, 0)) ||
      !zxv_equal(at(fields, 1), text("argon2id")) ||
      !zxv_equal(at(fields, 2), text("v=19"))) {
    fail("Invalid Argon2id PHC encoding");
  }
  zx_value costs = zxv_method1(at(fields, 3), "split", text(","));
  if (zxv_length(costs) != 3) {
    fail("Invalid Argon2id PHC parameters");
  }
  zx_value options = zxv_record("memoryKiB", decimal(at(costs, 0), "m="), "passes",
                                decimal(at(costs, 1), "t="), "lanes",
                                decimal(at(costs, 2), "p="), "length", zxv_number(32));
  if (!options_valid(options)) {
    fail("Argon2id PHC costs exceed provider bounds");
  }
  zx_value salt = unbase64(at(fields, 4), 8, 64),
           expected = unbase64(at(fields, 5), 16, 64);
  set(options, "length", zxv_number(zxv_length(expected)));
  return zxv_record("options", options, "salt", salt, "expected", expected);
}

static zx_value prefix(zx_value options, zx_value salt) {
  zx_value value = text("$argon2id$v=19$m=");
  value = zxv_concat(value, zxv_to_string(get(options, "memoryKiB")));
  value =
      zxv_concat(zxv_concat(value, text(",t=")), zxv_to_string(get(options, "passes")));
  value =
      zxv_concat(zxv_concat(value, text(",p=")), zxv_to_string(get(options, "lanes")));
  return zxv_concat(zxv_concat(zxv_concat(value, text("$")), base64(salt)), text("$"));
}

static void clean(zx_value state) {
  wipe(get(state, "input"));
  wipe(get(state, "expected"));
  set(state, "input", zxv_undefined());
  set(state, "expected", zxv_undefined());
}

static void rejected(zx_value state, zx_value error) {
  zx_value id = get(state, "id");
  if (zxv_is_number(id)) {
    zxv_call1(get(methods, "cancel"), id);
  }
  clean(state);
  zxv_call1(get(get(state, "pending"), "reject"), error);
}

static zx_value rejected_callback(zx_value state, zx_value args) {
  rejected(state, at(args, 0));
  return zxv_undefined();
}

static zx_value poll_guarded(zx_value state, zx_value args);

static void schedule(zx_value state) {
  zxv_method2(zxv_delay(zxv_number(10)), "then", zxv_bind(poll_guarded, state),
              zxv_bind(rejected_callback, state));
}

static zx_value poll_once(zx_value state, zx_value args) {
  (void)args;
  zx_value result = zxv_call1(get(methods, "poll"), get(state, "id"));
  if (zxv_equal(get(result, "state"), text("pending"))) {
    schedule(state);
    return zxv_undefined();
  }
  if (!zxv_equal(get(result, "state"), text("done"))) {
    fail("Argon2id derivation failed");
  }
  zx_value bytes = get(result, "bytes"), expected = get(state, "expected"), output;
  set(state, "id", zxv_undefined());
  if (zxv_truth(get(state, "verify"))) {
    unsigned difference = (unsigned)zxv_length(bytes) ^ (unsigned)zxv_length(expected);
    for (double i = 0; i < zxv_length(bytes); i++) {
      difference |= (unsigned)zxv_as_number(at(bytes, i)) ^
                    (unsigned)zxv_as_number(at(expected, i));
    }
    output = zxv_boolean(difference == 0);
  } else {
    output = zxv_concat(get(state, "prefix"), base64(bytes));
  }
  wipe(bytes);
  clean(state);
  zxv_call1(get(get(state, "pending"), "resolve"), output);
  return zxv_undefined();
}

static zx_value poll_guarded(zx_value state, zx_value args) {
  (void)args;
  zx_value outcome = zxv_protect(zxv_bind(poll_once, state));
  if (!zxv_truth(at(outcome, 0))) {
    rejected(state, at(outcome, 1));
  }
  return zxv_undefined();
}

static zx_value start_native(zx_value state, zx_value args) {
  (void)args;
  return zxv_call3(get(methods, "start"), get(state, "input"), get(state, "salt"),
                   get(state, "options"));
}

static zx_value begin_inside(zx_value state, zx_value unused) {
  (void)unused;
  zx_value args = get(state, "args"), password = at(args, 0),
           length = get(password, "length");
  if (zxv_is_string(password) || !integer(length, 0, 1024)) {
    fail("Argon2id requires at most 1024 password bytes");
  }
  zx_value input = zxv_array();
  set(state, "input", input);
  for (double i = 0; i < zxv_as_number(length); i++) {
    zx_value byte = at(password, i);
    if (!integer(byte, 0, 255)) {
      fail("Argon2id password must contain bytes");
    }
    zxv_set(input, zxv_number(i), byte);
  }
  zx_value options, salt;
  if (zxv_truth(get(state, "verify"))) {
    zx_value parsed = parse(at(args, 1));
    options = get(parsed, "options");
    salt = get(parsed, "salt");
    set(state, "expected", get(parsed, "expected"));
  } else {
    options = at(args, 1);
    if (!options_valid(options)) {
      fail("Invalid Argon2id options");
    }
    zx_value owned = buffer(zxv_random_id(), "hex");
    salt = zxv_array();
    for (double i = 0; i < zxv_length(owned); i++) {
      zxv_set(salt, zxv_number(i), at(owned, i));
    }
    zxv_method1(owned, "fill", zxv_number(0));
    if (zxv_length(salt) != 16) {
      fail("Argon2id salt generation failed");
    }
    set(state, "prefix", prefix(options, salt));
  }
  set(state, "options", options);
  set(state, "salt", salt);
  zx_value outcome = zxv_protect(zxv_bind(start_native, state));
  wipe(input);
  set(state, "input", zxv_undefined());
  set(state, "args", zxv_undefined());
  if (!zxv_truth(at(outcome, 0))) {
    zxv_throw(at(outcome, 1));
  }
  zx_value started = at(outcome, 1);
  if (!zxv_equal(get(started, "state"), text("started"))) {
    if (zxv_equal(get(started, "error"), text("busy"))) {
      fail("Argon2id provider is busy");
    }
    fail("Argon2id derivation could not start");
  }
  set(state, "id", get(started, "id"));
  schedule(state);
  return zxv_undefined();
}

static zx_value begin(zx_value verify, zx_value args) {
  zx_value pending = zxv_promise_with_resolvers();
  zx_value state = zxv_record("verify", verify, "args", args, "pending", pending);
  zx_value outcome = zxv_protect(zxv_bind(begin_inside, state));
  if (!zxv_truth(at(outcome, 0))) {
    set(state, "args", zxv_undefined());
    rejected(state, at(outcome, 1));
  }
  return get(pending, "promise");
}

static void zx_module_init(void) {
  methods = zxv_call0(zxv_native("argon2id.create"));
  zxv_export("hash", zxv_bind(begin, zxv_boolean(0)));
  zxv_export("verify", zxv_bind(begin, zxv_boolean(1)));
  zxv_type_source("export interface Options { memoryKiB: number; passes: number; "
                  "lanes: number; length: number; }\n"
                  "export declare function hash(password: Uint8Array | number[], "
                  "options: Options): Promise<string>;\n"
                  "export declare function verify(password: Uint8Array | number[], "
                  "encoded: string): Promise<boolean>;\n");
}

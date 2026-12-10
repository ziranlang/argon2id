import { native } from "ziran/host";

export interface Options {
  memoryKiB: number;
  passes: number;
  lanes: number;
  length: number;
}

export type Result =
  | { state: "started"; id: number }
  | { state: "pending" }
  | { state: "done"; bytes: number[] }
  | { state: "cancelled" }
  | { state: "error"; error: string };

const create: () => {
  start: (password: number[], salt: number[], options: Options) => Result;
  poll: (id: number) => Result;
  cancel: (id: number) => Result;
} = native("argon2id.create");

const methods = create();
export const start = methods.start;
export const poll = methods.poll;
export const cancel = methods.cancel;

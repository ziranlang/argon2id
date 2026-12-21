// Generated from the ZX01 image descriptor table.
export interface Options {
  memoryKiB: number;
  passes: number;
  lanes: number;
  length: number;
}

export declare function verify(
  arg0: Uint8Array | number[],
  arg1: string
): Promise<unknown>;

export declare function hash(
  arg0: Uint8Array | number[],
  arg1: Options
): Promise<unknown>;

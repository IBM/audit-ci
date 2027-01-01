function colorFormat(stream: NodeJS.WriteStream, code: number): string {
  return stream.isTTY && !process.env.NO_COLOR ? `\u001B[${code}m%s\u001B[0m` : "%s";
}

export const blue = colorFormat(process.stdout, 36);
export const green = colorFormat(process.stdout, 32);
export const red = colorFormat(process.stderr, 31);
export const yellow = colorFormat(process.stderr, 33);

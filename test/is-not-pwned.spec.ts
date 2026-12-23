import 'reflect-metadata';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { inspect } from 'node:util';
import { BadRequestException, ValidationPipe } from '@nestjs/common';
import { IsOptional, validate } from 'class-validator';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { IsNotPwned } from '../src/index';

const SUFFIX = '1E4C9B93F3F0682250B6CF8331B7EE68FD8'; // SHA-1('password') is 5BAA6 + SUFFIX
const OTHER = '0'.repeat(35);
const BREACHED = 'password must not have appeared in a known data breach';

const realFetch = globalThis.fetch;
const fetchMock = vi.fn<typeof fetch>();
const respond = (body: string, status = 200) =>
  fetchMock.mockImplementation(async () => new Response(body, { status }));

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => vi.unstubAllGlobals());

class Dto {
  @IsNotPwned()
  password!: unknown;
}

async function messages(cls: new () => object, value: unknown): Promise<string[]> {
  const errors = await validate(Object.assign(new cls(), { password: value }));
  return errors.flatMap((error) => Object.values(error.constraints ?? {}));
}

describe('breach lookup', () => {
  it('rejects a breached password', async () => {
    respond(`${OTHER}:1\r\n${SUFFIX}:42`);
    expect(await messages(Dto, 'password')).toEqual([BREACHED]);
  });

  it('accepts a password that is not listed', async () => {
    respond(`${OTHER}:1`);
    expect(await messages(Dto, 'password')).toEqual([]);
  });

  it('ignores padding rows', async () => {
    respond(`${SUFFIX}:0`);
    expect(await messages(Dto, 'password')).toEqual([]);
  });

  it('finds a match on a CRLF-terminated line', async () => {
    respond(`${SUFFIX}:42\r\n${OTHER}:1\r\n`);
    expect(await messages(Dto, 'password')).toEqual([BREACHED]);
  });

  it('hashes as UTF-8', async () => {
    respond('DF1D32A112FF1AD55C66D1B12CB38E7E8F7:3');
    expect(await messages(Dto, 'pässwörd')).toEqual([BREACHED]);
    expect(fetchMock.mock.calls[0][0]).toMatch(/\/range\/F517D$/);
  });

  it('sends only the hash prefix', async () => {
    respond(`${OTHER}:1`);
    await messages(Dto, 'password');
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe('https://api.pwnedpasswords.com/range/5BAA6');
    expect(init?.headers).toEqual({ 'Add-Padding': 'true', 'User-Agent': 'nestjs-pwned' });
    expect(JSON.stringify([url, init])).not.toContain(SUFFIX);
  });
});

describe('class-validator integration', () => {
  it.each([undefined, null, 12345678, {}])('rejects non-string %j without a request', async (value) => {
    expect(await messages(Dto, value)).toEqual([BREACHED]);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('skips an omitted optional field', async () => {
    class OptionalDto {
      @IsOptional()
      @IsNotPwned()
      password?: string;
    }
    expect(await messages(OptionalDto, undefined)).toEqual([]);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('supports a custom message', async () => {
    class MessageDto {
      @IsNotPwned({}, { message: 'pick another' })
      password!: string;
    }
    respond(`${SUFFIX}:42`);
    expect(await messages(MessageDto, 'password')).toEqual(['pick another']);
  });

  it('supports each', async () => {
    class EachDto {
      @IsNotPwned({}, { each: true })
      password!: string[];
    }
    respond(`${SUFFIX}:42`);
    expect(await messages(EachDto, ['password', 'other'])).toEqual([`each value in ${BREACHED}`]);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('returns 400 through ValidationPipe', async () => {
    respond(`${SUFFIX}:42`);
    const error = await new ValidationPipe()
      .transform({ password: 'password' }, { type: 'body', metatype: Dto })
      .catch((e: unknown) => e);
    expect(error).toBeInstanceOf(BadRequestException);
    expect((error as BadRequestException).getResponse()).toMatchObject({ statusCode: 400, message: [BREACHED] });
  });
});

describe('lookup failures', () => {
  const onError = vi.fn<(error: unknown) => boolean>();
  beforeEach(() => {
    onError.mockReset();
    onError.mockReturnValue(false);
  });

  class FailureDto {
    @IsNotPwned({ timeoutMs: 50, onError })
    password!: unknown;
  }

  const expectRejectedByOnError = async () => {
    expect(await messages(FailureDto, 'password')).toEqual([BREACHED]);
    expect(onError).toHaveBeenCalledExactlyOnceWith(expect.any(Error));
  };

  it('reports a network error', async () => {
    fetchMock.mockRejectedValue(new TypeError('fetch failed'));
    await expectRejectedByOnError();
  });

  it.each([
    ['a non-200 status', '', 503],
    ['an HTML body', '<html>Sign in</html>', 200],
    ['an empty body', '', 200],
  ])('reports %s without leaking the password', async (_name, body, status) => {
    respond(body, status);
    await expectRejectedByOnError();
    const logged = inspect(onError.mock.calls[0][0]);
    expect(logged).not.toContain('password');
    expect(logged).not.toContain(SUFFIX);
  });

  it('reads the body of a failed response so its connection is released', async () => {
    const response = new Response('error page', { status: 503 });
    fetchMock.mockResolvedValue(response);
    await expectRejectedByOnError();
    expect(response.bodyUsed).toBe(true);
  });

  it('times out when the body stalls', async () => {
    const server = createServer((_req, res) => void res.write(`${OTHER}:1\r\n`));
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address() as AddressInfo;
    fetchMock.mockImplementation((_url, init) => realFetch(`http://127.0.0.1:${port}`, init));
    try {
      await expectRejectedByOnError();
    } finally {
      server.closeAllConnections();
      server.close();
    }
  });

  it('accepts by default when the lookup fails', async () => {
    respond('', 503);
    expect(await messages(Dto, 'password')).toEqual([]);
  });

  it('accepts when onError returns true', async () => {
    onError.mockReturnValue(true);
    respond('', 503);
    expect(await messages(FailureDto, 'password')).toEqual([]);
    expect(onError).toHaveBeenCalledTimes(1);
  });

  it('does not call onError after a successful lookup', async () => {
    respond(`${SUFFIX}:42`);
    expect(await messages(FailureDto, 'password')).toEqual([BREACHED]);
    expect(onError).not.toHaveBeenCalled();
  });

  it('propagates an error thrown by onError', async () => {
    const failure = new Error('stop');
    onError.mockImplementation(() => {
      throw failure;
    });
    respond('', 503);
    await expect(messages(FailureDto, 'password')).rejects.toBe(failure);
  });
});

describe('timeoutMs', () => {
  it.each([NaN, Infinity, -1, 0, 1.5, 2 ** 31])('throws at startup for %d', (timeoutMs) => {
    expect(() => IsNotPwned({ timeoutMs })).toThrow(RangeError);
  });

  it.each([1, 2 ** 31 - 1])('allows %d', (timeoutMs) => {
    expect(() => IsNotPwned({ timeoutMs })).not.toThrow();
  });
});

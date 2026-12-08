/**
 * The compute provider: a POST of the job bytes to the signer, and the locktimes it reports.
 *
 * The job holds no secret (see job.ts), so the provider is a hash-power service, not a signer.  A spend is paid to
 * it in the transaction itself; see the note in the README of pqsb-signer.
 */
export interface Provider {
  url: string;
  token: string;
}

export interface SolveOptions {
  maxHits?: number;
  batch?: number;
  timeoutMs?: number;
}

export interface SolveResult {
  hits: number[];
  seconds: number;
  searched?: number;
  raw: string;
}

export async function solve(p: Provider, job: Buffer, opts: SolveOptions = {}): Promise<SolveResult> {
  const timeoutMs = opts.timeoutMs ?? 600_000;
  const body = JSON.stringify({
    jobs: [job.toString('hex')],
    args: ['--max-hits', String(opts.maxHits ?? 8), '--batch', String(opts.batch ?? 1 << 24)],
    timeout: Math.ceil(timeoutMs / 1000),
  });
  const res = await fetch(p.url.replace(/\/$/, '') + '/solve', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + p.token },
    body,
    signal: AbortSignal.timeout(timeoutMs + 60_000),
  });
  if (!res.ok) throw new Error(`signer HTTP ${res.status}: ${(await res.text()).slice(0, 200)}`);
  const out = (await res.json()) as { code: number; stdout: string; stderr: string; seconds: number };
  if (out.code !== 0) throw new Error(`solver: ${out.stderr.slice(0, 300)}`);
  const hits: number[] = [];
  let searched: number | undefined;
  for (const line of out.stdout.split('\n')) {
    const w = line.trim().split(/\s+/);
    if (w[0] === 'HIT') {
      const b = w.find((x) => x.startsWith('b='));
      if (b) hits.push(Number(b.slice(2)));
    } else if (w[0] === 'DONE') {
      const d = new Map(w.slice(1).map((x) => x.split('=') as [string, string]));
      if (d.has('searched')) searched = Number(d.get('searched'));
    }
  }
  return { hits, seconds: out.seconds, searched, raw: out.stdout };
}

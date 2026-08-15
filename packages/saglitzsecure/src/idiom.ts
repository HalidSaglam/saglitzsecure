import type { ProjectProfile, ScannedFile } from '@saglitz/security-core';

/**
 * Projenin kendi yazım biçimi. `remediation_plan` bunu üreteceği KODU projeye uydurmak için
 * KULLANMAZ — bugün öyle bir uyarlama yok. Kullandığı yer: `change.tailored`i belirlemek
 * (`isTailored`) ve okunan gerçekleri `change.idiom`da listelemek (`idiomFor`,
 * `remediation.ts`). `res.cookie` kullanan bir projeye `cookies().set` örneği vermenin
 * teknik olarak doğru ama uygulanamaz bir plan olacağı doğrudur — ama bunu önleyen şey bu
 * sürümde henüz YOK; `change.snippet` bugün her projede aynıdır (bkz. `RemediationStep.
 * change.snippet`in doc yorumu, spec §5.1). Bu tip burada kalıcı bir kapasite VAAT etmez,
 * yalnızca ne tespit edildiğini taşır.
 *
 * Burası yalnızca TESPİT eder. Kararı `remediation.ts` verir.
 */
export interface ProjectIdiom {
  framework: string[];
  packageManager?: ProjectProfile['packageManager'];
  cookieApi?: string;
  headerConfigFile?: string;
  envExampleFile?: string;
}

const COOKIE_APIS = [
  'res.cookie',
  'reply.cookie',
  'cookies().set',
  'cookieStore.set',
  'res.cookies.set',
  'response.cookies.set',
] as const;

/** Framework'e özgü olan, jenerik olana tercih edilir: kullanıcı orada yönetiyordur. */
const HEADER_CONFIG_PREFERENCE = [
  'next.config.ts', 'next.config.mjs', 'next.config.js', 'next.config.cjs',
  'middleware.ts', 'proxy.ts', 'middleware.js',
  'vercel.json', 'netlify.toml', '_headers',
];

const EXAMPLE_ENV = /^\.env\.(example|sample|template)$/;

function basename(path: string): string {
  return path.split('/').pop() ?? '';
}

export function detectIdiom(
  files: readonly ScannedFile[],
  project: ProjectProfile,
): ProjectIdiom {
  // Uzundan kısaya sıralanır: `res.cookie`, `res.cookies.set`in bir alt
  // dizesidir (`res.cookie` + `s.set`). Kısa deseni önce saymak, daha
  // özgül olan uzun deseni asla göremeyen bir sayaç üretirdi.
  const byLengthDesc = [...COOKIE_APIS].sort((a, b) => b.length - a.length);

  const counts = new Map<string, number>();
  for (const file of files) {
    // Uzun bir desenin kapladığı aralık, içindeki kısa bir deseni bir daha
    // saymaz — aksi hâlde tek bir `res.cookies.set` çağrısı hem kendisi hem
    // de içindeki `res.cookie` için ayrı ayrı sayılırdı.
    const claimed: Array<[number, number]> = [];
    for (const api of byLengthDesc) {
      // Nokta ve parantez regex metakarakteri; kaçırmak yerine düz metin sayılır.
      let index = 0;
      let n = 0;
      for (;;) {
        const at = file.source.indexOf(api, index);
        if (at < 0) break;
        const end = at + api.length;
        index = end;
        if (claimed.some(([s, e]) => at < e && end > s)) continue;
        claimed.push([at, end]);
        n += 1;
      }
      if (n > 0) counts.set(api, (counts.get(api) ?? 0) + n);
    }
  }

  // Bir proje birden fazla biçim karıştırabilir; baskın olan onun kalıbıdır.
  const cookieApi = [...counts.entries()].sort((a, b) => b[1] - a[1])[0]?.[0];

  const headerConfigFile = HEADER_CONFIG_PREFERENCE.find((name) =>
    files.some((file) => basename(file.path) === name),
  );

  const envExampleFile = files.find((file) => EXAMPLE_ENV.test(basename(file.path)))?.path;

  const idiom: ProjectIdiom = { framework: project.framework };
  if (project.packageManager !== undefined) idiom.packageManager = project.packageManager;
  if (cookieApi !== undefined) idiom.cookieApi = cookieApi;
  if (headerConfigFile !== undefined) idiom.headerConfigFile = headerConfigFile;
  if (envExampleFile !== undefined) idiom.envExampleFile = envExampleFile;
  return idiom;
}

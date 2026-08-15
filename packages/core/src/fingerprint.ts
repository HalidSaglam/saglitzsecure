import { createHash } from 'node:crypto';

/**
 * Bulgunun taramalar arası kimliği.
 *
 * Satır numarası İÇERMEZ. Bir düzeltme uygulandığı anda satırlar kayar; satıra
 * dayalı bir kimlik, tam olarak doğrulanması gereken anda her bulguyu
 * "kapandı, yenisi açıldı" gösterir ve `verify_fixes` işe yaramaz hâle gelir.
 */
export type Fingerprint = string;

const LENGTH = 16;

/**
 * Girdi olarak `Finding` değil üç alan alır: parmak izi, `Finding` inşa
 * EDİLİRKEN hesaplanır, yani o noktada henüz bir `Finding` yoktur.
 *
 * `excerpt` çağrıldığı yerde ZATEN maskelenmiştir (`evidenceAt`), bu yüzden
 * hash'in girdisinde ham sır bulunmaz.
 */
export function fingerprintOf(input: {
  ruleId: string;
  file: string;
  excerpt: string;
}): Fingerprint {
  // Alanlar NUL ile ayrılır ve ayrıcı KAÇIŞ DİZİSİ olarak yazılır (`\u0000`),
  // ham bayt olarak değil — ham bir NUL kaynakta görünmez ve kopyalanırken
  // sessizce boşluğa dönüşür.
  //
  // Boşluk ayırıcı olamaz: `excerpt` zaten boşluğa normalize ediliyor ve dosya
  // yolları boşluk içerebilir, yani `ruleId='a', file='b c'` ile
  // `ruleId='a b', file='c'` aynı diziyi üretir ve iki farklı bulgu tek parmak
  // izinde çakışır. NUL hiçbir alanda görünemez, çakışmayı yapısal olarak keser.
  const normalised = [
    input.ruleId,
    input.file,
    input.excerpt.replace(/\s+/g, ' ').trim(),
  ].join('\u0000');

  return createHash('sha256').update(normalised, 'utf8').digest('hex').slice(0, LENGTH);
}

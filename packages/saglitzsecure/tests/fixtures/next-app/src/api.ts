export const ENDPOINT = 'http://api.insecure-example.com/v1';
export const STRIPE_SECRET_KEY = 'sk_live_51HABCDEFGHIJKLMNOPQR';
export function setSession(res: { cookie: (n: string, v: string, o: object) => void }, token: string) {
  res.cookie('session', token, { maxAge: 3600 });
}

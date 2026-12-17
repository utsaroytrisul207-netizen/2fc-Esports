import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import admin from 'firebase-admin';
import crypto from 'node:crypto';
import { generateRegistrationOptions, verifyRegistrationResponse, generateAuthenticationOptions, verifyAuthenticationResponse } from '@simplewebauthn/server';

const app = express();
const PORT = Number(process.env.PORT || 3000);

// ==========================================
// GLOBAL REQUEST LOGGER
// ==========================================

app.use((req, res, next) => {
  console.log(`[REQUEST] ${new Date().toISOString()} | ${req.method} | ${req.originalUrl}`);

  res.on('finish', () => {
    console.log(`[RESPONSE] ${req.method} ${req.originalUrl} | Status: ${res.statusCode}`);
  });

  next();
});

const OTP_TTL_MS = 60_000;
const RESEND_COOLDOWN_MS = 60_000;
const RESET_SESSION_TTL_MS = 10 * 60_000;
const MAX_OTP_ATTEMPTS = 5;

function required(name) {
  const value = process.env[name];
  if (!value) throw new Error(`Missing required environment variable: ${name}`);
  return value;
}

function parseAllowedOrigins() {
  const raw = process.env.ALLOWED_ORIGINS || '*';
  return raw === '*' ? true : raw.split(',').map(v => v.trim()).filter(Boolean);
}

app.disable('x-powered-by');
app.use(cors({
  origin: parseAllowedOrigins(),
  methods: ['GET', 'POST', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  maxAge: 86400
}));
// Push requests can list up to 500 users, so this route needs a larger limit.
app.use('/api/push/send', express.json({ limit: '200kb' }));
app.use(express.json({ limit: '20kb' }));
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
  next();
});

if (!admin.apps.length) {
  const raw = required('FIREBASE_SERVICE_ACCOUNT_JSON');
  let serviceAccount;
  try {
    serviceAccount = JSON.parse(raw);
  } catch {
    throw new Error('FIREBASE_SERVICE_ACCOUNT_JSON is not valid JSON.');
  }
  admin.initializeApp({ credential: admin.credential.cert(serviceAccount) });
  console.log('Main Firebase project (users + shared data):', serviceAccount.project_id);
}

const db = admin.firestore();
const auth = admin.auth();

// ADMIN AUTH PROJECT (fc-admin-fe667) - used ONLY to verify Admin login tokens.
// Shared tournament data still lives in the main Firestore above (db).
let adminAuth = null;
try {
  const adminRaw = process.env.ADMIN_FIREBASE_SERVICE_ACCOUNT_JSON;
  if (adminRaw) {
    const adminServiceAccount = JSON.parse(adminRaw);
    const adminAuthApp = admin.initializeApp(
      { credential: admin.credential.cert(adminServiceAccount) },
      'adminAuth'
    );
    adminAuth = adminAuthApp.auth();
    console.log('Admin Firebase project (admin login only):', adminServiceAccount.project_id);
  } else {
    console.error('❌ ADMIN_FIREBASE_SERVICE_ACCOUNT_JSON is missing. Admin login verification is disabled.');
  }
} catch (error) {
  console.error('❌ ADMIN_FIREBASE_SERVICE_ACCOUNT_JSON is invalid:', error.message);
}
const resendApiKey = required('RESEND_API_KEY');
const resendFrom = required('RESEND_FROM');

const LOGO_BASE64 = '/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAYEBAUEBAYFBQUGBgYHCQ4JCQgICRINDQoOFRIWFhUSFBQXGiEcFxgfGRQUHScdHyIjJSUlFhwpLCgkKyEkJST/2wBDAQYGBgkICREJCREkGBQYJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCT/wAARCADIAMgDASIAAhEBAxEB/8QAHAAAAgIDAQEAAAAAAAAAAAAABQYEBwACAwEI/8QASRAAAQMCBAMGAwQHBQYFBQAAAQIDBAURAAYSIRMxQQcUIlFhcTJCgRUjUpEIYnKCobHBFiQzotFDY5Ky4fAXNFODkzVzo7PD/8QAGgEAAwEBAQEAAAAAAAAAAAAAAwQFAgEABv/EADQRAAEDAgMECgMAAgIDAAAAAAEAAgMEERIhMUFRYZEFEyJxgaGx0eHwFDLBI/EGQjNSkv/aAAwDAQACEQMRAD8A+V8egY8AvjbljKI0LOWMtflj218bAY4iAXWmk3xsE4IRYUtUZxbbCSlVgVKA1D2xHQzrVotpVyxnGEf8dwAJGq0YaClad9x0xJDBSORwfy/lifWEd0psN2TLcJtpTfSnqfQeZ5YOt5ey1l11LdYnOViok2FPpZChq/Cp7cX9EBXvhZ04vYZqrFQmNt5ckkxYDstwIZQpalbAJHPDbD7NK7wEvzGGaYwrcOz3UsAj01EE/QYfY1GzTGgplLTROzmkrHhdkHRKcT6Xu8o+2n2wAmT+zakPKdmycwZtm81OvOiEwo/W7hGAGUvNh5Z/HmtNnhi/VtzvOSGDKuW4hvUc3RVqHNEKO49/mISn+OOzNNyD8KF5knk8+G00gH/Mo43/APGSnUwkUDJOWINvhcVDMt3/AI3T/TEpH6SGdeHwYzyo+1gIyGmAPYIbx7A//wBTzCGekHv0sPAn0C3j0rJQIC8tZqUg81BYJA9tGNvs3s+5O03M0O/VSkKt+dsdGe2TtRag/aq5VXcgl3gB5UlQb4ltWm+m17b44PfpIZ9bIBnPgdUO8N5KvotGOAEmwB5he/KlAxXHI+yxzJGSKmP7lmmTEV0TMiGw/eRqxAm9i9YfbL1EnUyuISL2hvgrt6p54Jx/0g1zBozBlTLNUSfiU5Twy4f32yP5YLxM2dlGZFhTkCt5WlH4XoD4lsoPmUKssD2wUBzdDzQjUtf/AORoPd7Knqvl+pUd8tVCBIiLTsQ4gj+PLEYNhMcK0g9D74+lI9JzFLp7j+Xq3Ru0OlNjxxHBrkoT6tqs4k+xPthBqOWsmZlecaiF7KVYSreLNv3cr8tRA0fvAe+CtmI/YILoIpP0Oe4qqH4qm2AvQdJ2388daU0HneGT6qNunlhqzNlSs5dQ2xVIam77agNTboPJQI2sfPAJsFlASlktk7eEcjg7Xg5hJTUzmGxUR51DXEs2vWgE3J2ViAX+Jz29MEBFkNuLUpaXEj4t7++2IT8T7tLzGqxJ8J6Wxu6WsVwKb+FXLEdY07dcFKfKjQo0zvMMSHnU8NlxS/Cyb7q0/MbbDoL33xBeAJCgk78tuePBxvYrTmAAG+qjkWO+MxsU2xmNLC9GwxulBPMY1AuRhwyx2f1PN1MmyaMgS5MEBbsJH+Mpsj40D57G9wN+u+AySBgu5NRx4kp6cTqXTXZinHk2DbAC1Ei/0tj1+nOtr0FspUDp02sb/wCuGTKDbiY0qMlDRcCgtYVYhSAbKH054XnnwxlzVY6LoBPUNjfp9soSlpLSXEJSFKVdKQTfnz/6YY6dl2BS4grOZFJgxHhqYZSkKkSvVpJ5J81q8PlqO2DM/LsDs/LEl2OmrVeXvBp6hqSyDuFPJ6nfZvrzVtsYcgtUqUaxmNwVvMkghTcdxWpqOflK7fEfJI28rDfCfWB4BGh5n7vVSonFO4hti4bdg+/d6IpZqVZpQdlvNZOyku1m03L83y2+J0n1skdE4hJztAy8w4zkemiCpHheqkkJXJ9y4bpbv+FNz6YHVuclbomZlnu1WqOghNLYUU8FPQPLGyE/7tG/mcDWqa/VUiXVSmPDaNmWGAENja5SlI+GwsSrc+5wRsINsfIafKkPfJJd58SUBq1YqVYmOPOy5Et9w+J5SlKUr6nxfy9sQlUuS3pW6y6nXyUtJF/zw2om9+/u8ApgxEmwDI0qdHmTzt6Xv5nEpNJjIbUXZaik2NlOEhXuL88URGQLNyUxs8eLtC6TW4KzsEkn2w4dnGQJmcsyx6bHGkE63XSPCy2Oaz/QdSQMPGQ6p2fRYclqv0FEh+OC4l/Ut0rt00XAP9OvniwKZm+g5cy9Nn0GNHfqLrHeQzFjcNGkchew1JQLk9SdR9odZWSsJjDTffsV6IQlmKMXKd5kLJbdNb7MgGj/AHbiGPtr89d//Vv4/wDptj5K7SclTMl5kfpstOof4jLoFkvNn4Vp/qOhBGLaVS4Scpf2q/tG0rMyZplce6tVwm9r2+G30thkrWaqBm3KUSpV2DHj1KPH7wtmXF4iEpPME2OlK9iOoJGEoJXU78WoOR716eidE0NO312/7XymqNcbjGhiEeIAjyOPoalUvsbzdpQVR6a+vkWnFxyD7HUjBSqforIkMfaGX681VWCLpZdUltXsHE3SfyGLEde11wQRbeFNdTsuA5wF+XNfONPqlWpMluVDlPIdbN0OoWUrTbyUCCPzxZ9J7aIWaGmqZ2h0xutNgBCKgCGZ7A80ugWX7LG/niHmfsdq1Ec4HBeQ+eUeQnhuK/YNyhz91RPpiup1LMV5TT6VtOJJBSpJBSfI35YOySOX9TmtT0j4hiIu37tV+Io9ToNGdn5YmN5zyePFIgvIIfhg89bfxNn9dGx6i2EurZSgZgjvVrJjynUIQVyqa8R3iMPMW+JH6w289OEXLedMw5JqzMunT5ESRHNkLbXchP4SOSkn8J29sW7S5lI7T3mqrldxrLWe2ru91ZXw4tTUBclon/DdPVB2PrzxxwdHm7mhMnByOY8x7qoVQSGlhJUHmtlpOxI67Y4R0oREdSohwJVbT1APXFqSaVHz06+G4YpGc4ZIfglHDRMKfi0J+Vfmj6p22wjtUFcx15hxLcOSg2KXBpC/MeW39cFEwIzWhSOcbxZ3SlUICo2hw6ilzlcf1+uOCbJaVcqKttO+ww41DL9ThyWorzaXGiNKEataVAnpbqTjpm3s4nZNgQpNYHdH5t1ohqF3W2wPiV+G99knfztjoqGZAnVAlpXMJysdxSQ4daLqN1AAAAbWxmCVHqbVJdkuqhsynVsqbZ4ouGlH57dSBe3qb9MZghe8Gwb5oTIIi2732PchSBh/7JM0SMtZrhyYz3DcUrhpvyKjum/oTsfRRwlU55iNMZekxUy2UKClMKWUhweRI3A9sEYKy5Icn6UM/eakIbFkoN77DyG2BVLQ9haU1RtJeF9eZt7MMs9rlKarsNtNLqUlGrvDafCpfVDyRzIO2ob9d8VPUsnP9lwQ2aaX69JWGoLSU8VGq9uN5KN7aUee6hsBh4yZmqpR6XFrFJfSY7qAuVGPiQHD8QUnpvyPkcWVGzZRMzsMoulmak60Mu2BS5axLauihf0NvPHybKxzMnZgbFawzUlwwXadu0e3FUc1Rad2b0qTPzI737MkoEuKUvUGVqFy2FHYnqtfT+dO1rMSpk1TsMlUlRBXLO1vRofKB+I+I+mL0zV2URsxVKXSnKs+ioto7zBelqJS62T4ml/rBQvrHnuPKvcs5LqGUM6tJqtMCjHNzx0XS0VbIcB+FQvax3H5YfoqiMB0zjd/83BBkifKQxug5nim/sv7EW6tH+1MylyOHEFbUUGz71xspZPwjqBzPpivM7FEWE2xFccShJLB0uApUTdSri25sQPTF7uZncpcBTypFnlpPJQKysm1/p/PFN5uZoMyhrlykFM5aCpgId2SQrz3uCCPrfzxvouaSeYvk02Ldex8VM5pOWXqkqnSFMF1slHDKLm/RQ5Efn/PDblTM0HL8uRNkF5xwx1IYS0ltadZI/xAoi6NtwCCeR2uCo05DaUpU/GKkL3bdSi6gkHnbqPXntg6iTS2WUKelsLaVsSlB2Ply54v9l923Xz0kMjGtcRkmCVmnL9aWlUOnxYszvLbLSSzZZYCUpuFIskf7TUFXvqFj5FKTKm0Wpx2plIXR4L6kriOKUSGnbDnqN9K/wAr26Yrh2rUWNKRMh8V7hq1X4JCTa3XbE+v5nqOZ2Ls1eU8wEAKju7LaA2APmPJQ/gcTq2kx2aNN+5VOjaktYWA5nZvVpu5YbZqQkjhmkrPETTvm7xf/Bt/6N/H/lwBrs+dVqgqDCo7tagtuFc1aVkB97yBSblKfTa98LCu0mouZUbpRQsVRsloTL/7Ii2r9u21/rzwrw811+glLcCqSGgne17j8sI09FKTeS1xpx4qjUVhaA8X8dnDNWUmnZXkOCPUKbU6PIPRxIeSPYLCVfkcMcWkVzLzCZWSa28txsXUzGeUVEerK/F+VxhPy3295miNBit0ym16DyU1KZG49D54Z41d7Oc/LS5S58vJta+Rl5wuRirySSbp+hHtg8gkaLPGX/0PdLipY8jrGa7svLai8Dt5VMbXR880xotrOhTwa1NqP+8bPI+oscDsydnNPz1MiJoMptSZKglJWouBlsfEtDnxFKR8i79ACOWBmZjMgFMPPlO77HV4GazDILg8vFyX+yux8jiNSKlWezBH2jl96LUqPMUB3hDdw4OfDJO7av1dr+Z2wu2EA44Mj5HuRi0saerN2nX5CJ9pH6PDdIp6qhlVciaw2i7sN4hbrYA3WnbxDa5A3F+oxUUYuUdKJkZfDktAKUGyAF2OxHkoeY3x9IUrtGTmKL3yI4ptxNtbJVZbSv8AS/XFdZ0yZUs156Mei0NCu/DXxmEhLalJ2W4o8keLny58t8Ho617rxVA0UqalwWewojQJ7PbVFbQ84IGd4IHcqgDoFSSjcNuEcnRbwr6/nhlgZMf7R4yzJpgj5jiK4EsrTw0uG9uIeiVD5h15jnjrlLsgp+Xq1GpaKm89UG2u8T3mdgkcktN+RvvrO+2wxccrN9Jy+w42CH5fNaEG5K7fOrqrb326YUdVtLyxpsNn30TUT3wgGIXJ2bECpGQ6B2d0hNXntNz6hDbs2+tPwrPJLYPIk9efPlj5h7Yq+9myvy1uvanmHOFckBG1yu3X4jYegGL/AM51uoyaQ9WJ7+lkJJjx+QC/lsnr539MfK+YFaXNayPEVE25KN/i9z/TDNBGHyl+wf1ZqcYYXSG7na8BuS2qMthovEC17X9cZjV9/iApJ5dMZi8opAXULelQgyhlPBjErUtKAFeIgeI/QAYZMqUB+uqjQY6AVPPJaN+Vzvcny5k+gOFWMhSlJQNIKjbc4sKlleVclzaiknvtSUadCA5i4BeWPXSUoB/3hwlUk2DW6lfRdF4WB00guAP9J9Rlmvy2YNdylUEOUmBELXCgEre4guV8Ru3jC1XIIuLACwtgdTO0GFPddiVthUCU2oBT7SDw9X6yOaDz3G3oMSezarudn9aj01LnGeWxxn2VLslw81oHkbeIeRT6nFi1N7JWfEl9+O2iYU/E8A1IT7ODZY97+2PnapzA60jbjYRr8pqne8vxO0OqW5FWqkxdOmNv98XDUSy+2oKU42eYB+axANjvgd2n9oTMyhsxGnW2nim6Dp1JSokhSkg7+HbblcnmRtAq0eJklmUwxOLSm0iynVaOIlR2SpIvdVr2UkfliqKtUqrWZzkyYrvwR4U6btlpPRKU7aQOgwz0bQiV4kOg0QukqhkDLAdo+S5vVKrQgH36i+s7E/em1/br/LEuptVeeYr7raI7bjHFbTcBIQTq5et7/XExh2n1imhMtPEU0NPECBxEftDqPPD3Vu5ZkyTCqEdKF1SlPapUdHMoNt0j8J0gp9rYuyHqyHAKPEOtBY52RsR/VGyZmWirpMOPUgIUimLHdn2mwVpBO12yPGm5N7b7nYjEPMlERUJNTqLKVuo4fGWI8Tu7JIIFyg28xyGBb2YY9UnUiI5om8Nt1l1WkiyNyDewOsc/QgY5xKxUZ0diM5NeKVqCU2VYaAR8QHxb254wII8ZkzBTf5U4YIAQ4aZju91Kl0umKhRJsJDrbaj94VucXdJBPQBOokeEDkMLpgssSu8NAs8/AOW4sfbDlUKQKcy3Gi3eS4dY0731b7Ae/wDDAybS4nAcaaU931kkuhVtFhzt7dcTxUkOsCbL6aOiidEHyNF9e5LbiWydVt8RiwzIdsElShzt0x2ejS5EtyKwlJU2opOlQOog22PX0tzxuiOqCiykq4l7aBzKvL3w2BhGuamzTtlcWgdkaldZFMkJg8RtCtBFrgbJ9MBUwApQKlj1sOWPoSkwktdj0mG6Iq5TrneHUcO60NgEcYHnpSdvLSFHFM91WmpCEhhbkrihAbCbgqvyt19uuOQzOzCmSYJ5MZ0CIZdz3UKKlNLmPd+o7o0ONytw2n0vfb0P8OeDcR5NHJq2W3kS6LKBEynvnUjR1uDuQP8AiTzuRvhWqFAmsSVNy2lMuldlMBspO/TfYYursNytl9pM7MDtOIZ7yGIzLzhcS0UputRvsojbci252wCpLI2GXZtGw/PFeZK5r+x9+FKyB2PzKxPi12nTJFKpD6eIW5Dd3iDzQkHZQ8lna3TDxXM25dyNFcg0rhLcQdKlX1hbn6xG7iv1Ry62wl527YKpNdXSqGy63HWAVK1eN1J5alDkCPlH1OFSjf3p1D0Rlyq1JWyUBJ0M+gsN7eSR7nE2Zjp2hzkQNLnFz8huTVSqrVGWp8157uJmr1vvOqCVobA2BV0O5Nh54F1TO0Oluw4dIjOSXpKiluQ6m9z+JLfM3PU/ljsnKtQrdW+zazJ0SEtB95Ldl92QTskJ+FKlepJtzw+053J2RmhJZQJM/RYuNqD0hQ8i4dkj0TYemFCI8Vjmd2zn97k31oY27Rc7Eqz8uVWiuVCrV2rIdotSioaDdQ1B0OKAsEo+UIUR4jYWJFsUdnGlyqZU6hTJ7SSGSttspFgCm5BHp/O+LezrWEdo9YquXS8pFSTBMmE2lXgS4nxpZ9SUXv5lXpivKm8nNOSolVspU+EPs+Zf4lWSeEs+pQCn3b9cWKR5ay/d8FDpoxJJ1Tznn3d33aqmW2bm4IPXGYnVGOGuGeZW3fbrYkX/AIYzFtrri6iS0/VuLStKRG7zLQiylKUQEgC99+WLUlxG6jn2JR1EdwytE+/Pyl4eNw//ACKP0QMKvZZDbVmZmZJRdinpXNdB/C0kuW+pSB9cGaI+7HyVXq++oql1eSWtR5qFyVf/ANMT6l+Zt3c/hVY2lsDWbzfklmTU59TzSupR1raW28CHgSEskna56W2H0xZ5qNVo9Kku5hjsxlsBOl1pCdUpSwdCEFJ0kEAkqHID1xWOWJE+TGk0xpR4Mx9t90AbKKdQF/bUcNOYq4GWKVSlRo76I7AcIfUpRU4rnaxFrCyR6DAJoRJI2O2iaiJp6Yzk2xXWiF1DMAdlVBxs09lN1Mo+7bbJ5bD4z6czgM/GNImp7qW3WnDZlSVeFKjvov8AhV08jbzOCMvMDTlNajMRERGBq4yAoqK1+Zvvy5DC6227NU/G+90ghaSn5QTsfzxYiYGjSy+ZqJDK4NBxHepVYhqeQ1Piu8GWoXCQnhhYty3NycQaRWZ9PnXbW5GfSDy+FXUjysRzGCeXoc51jT3Fh9yUVKbeUjxLQCUm1gVc0nDDLyJLYhwnChanCtDWgpBUokHbw+Q97Drg4aDkUm57m5hLU+KytP2lFcEZ62lbBOy1HqnrYjy3x2bo81yGFSYTjQUQQ0Um7nltYDSOdhzPM2xZXZ1U6PSZr1JpsaBLqxUVJmv2Uw00E76Sd02N9x8W3oMdKh2vvOTXYU6K/IZ16m0TwW2nrHawA1W6jnjUDC42A7O8n0Qqyctbe/bAvYD1Oy/igdFE9uCHJrbxSEjSWrApRYCwuNwBY+46XwSi5FnhmRU2W1yUSmXI8dtCDrdKhuUp5gAXufp1wSRnCrLkpRTcoUZbegKbdaYW6haD1BJ5c+fLcYm1bOmbszR00mlUxiWpoBDj8RgNNtq/Clza1uu+Fajo+mJOF1iqVD0z0iIgJI7tPFV9Dy87lStoNVpygykJdVHlJ06kggkHzFgeX8MSu0WnRKNIgz6U13r71xlSCFXjPJ2KNZHj2IUm41WHUYN141WTw6FUm5BTGd08V1wLCytvxEK6DnsT0v0wEEhESBSJEIhDkiGjv65J1sKKCUoWAQRqCkKUFXv4ttsR3XZNe97K9P8A5YWvAw3/AJr6q+KVS5EjshaoQqXBzH3HSl9LaQUrN1pa5W0XBGnqATiiclxGHZ0qp5hYcjNRbR22gjd5SAQviKvcJbskKAG5IBPTFy5XptHn0yHmPi1OTJTB0kx4Ty0KcAKQ6NgCQm45kdfPFQVCquM0HMk2POfkSHmwyw9LQlpTTaHASEXNyq9zYc9ybnCkMkmEstbFbPxsUk2NmMm5sLqbmtMnPtfcrNMivuNSV8KM2kbtgABNrbDwjkfP0xYlGgOUDJrVLSUIU0y5x16wG0uuHxHWbDYEC9+mK5y9nt+kRBQqFCFUqE0JQW2tRStQF7qULE23ulNkgXucGHZiYaUSq9mKJJqiPhGrWzB/+00gEFQ/GRt088Zma9wDHaDTeVXiijuLEZckVhZPhsvOSqlMHBWviOMxz4kiwCUqUqwFkgdD9METnKhUWH3TKtJU6i+lfCBS2Tf53TurfoMLWWnqRVkSHw9UaihslIekBLLS3SPhSFEk87k22HqRjvMyrOepoM1xbgK7MR2GFhlJPNS1kDYC529sCkdchjz4IjqZpGNud9EIlZjjQTJk1WqpU/Je4rzMcletdtkkDYADYXIxpJrWaKiyoZcy24nYrcmupDmhI5qUs2bRhny5T8mUJv8A+lCe8F6iXEGQSrzTqsgfQY5dpWaZeZqe7Q4riqfERHU6ptO9rC+lWkc9NzYDYW6nHozE9/Zbfv05IEzZWDCBZUVRM1zKLnKPV1vF99EgOrcKrlwg+LfrcXH1xY0eHHidotTo7JApmaYpeiE/DxFfeN2/9xJT7LxVGZqYqj1FTZ0KW0r4kXKT1Bw/1eat7IeUsyxTaVR5RiqUOdrhaL/kkfXFyZjQ5pGjhb+j7xUmB743m+rTdJGYnn1z3mVoSlCVW0BNtNumMwydq1PaZzVJkxRpizQmW2By0uJCx/BVvpjMGhd2AE7Wxl8xedufNdaIEU3J+aqkL8Qw24aVHzddSD/lQrGlYW5EyXRKeygqOgvugc9wn+q1Y1lq0dlNQUBpL9UjtEeiWnVfzIwRz1HTBZoaGyeK2lJW3yJTv/PbCUju0O/0CaEeKUNJsA31Qvs7jBc8x12aaHicccWEBFviuTyBG3vbDBXqXleQxLqkeovSC3pHBStkBC1AlI07FSU+EEovuTy0m8eTlaqQcuPVdv8AuUea3qJkJH3hU54UJHO+xO176cKEqA9CiBb1SZJUCC0jSpSPQ25YPSWkcZWlJ9NOdG1tOMw1esASZbjulRYQSop5BSQP9MBJFTcUtDQKUtIWVgJFgRzF/O1rYOMQ6xLiojUyBKBcNlrUgJDiTyFzyHPBqF2WtsoL9YnXeQn/AMlEBW4T0Cjbbf0HvigXgG5UVkT3Nwx67VmSKyiHFbbkuKbbSPvLc7eJVv44aM11iYpuK6oOIYdUW3O7nSUbXKEK63AIUrqRbkN/c/Zdh0LK9NNPQ6xGEkodUqzfH1NEJXpG5Tq21Em+rpywkVTNyajRI0MJAcYtqXe5URy9h/qccc0lwJWY3gMcwHNEZUio06pocpsKDS+IpEplMl4KUhOoFN1WuTcdd9/LDY9X831kxGqhFh1uFVUcTQyL6ATYgqIug7Xv5dcVswj7VZbZYpaFOaiVOOLUVO3+HboPK25w9U2QxlZMZqcqQqopQlKKVBWS4tdubhFw3fbwi6vQYFNLGHgvF/VMU9NO6N3Vm26+nymilS81UekSMu0qhPrp6isOlV9a0q52O2lIsLEjpc87Y8VNplPZSzXM5uIcbSEJhUhKSRYWAUpIKQfO2AD5q+YHRFrEwU2K4ramU/4ifJZvuf2iT6YccrRKbQZGmjUqGw8ym7suWeKRbmQSNt/IYm1FTG9xLMvNfRUXQ88cQEmfkkyrVmLEiynYVPqhU6hQ48hwrQ54SAVAoFjY9D6YWEZrpVPo1IYkF6ZNZjhtadnAhIV4UgK2bUAN7XO/nj6al5ojTGotMqkaLVoL40qLyBZZPMjqm3IdeuKp7KcpZZf7capTJUSBPgRm3XmES2yskpUNBT05KF7+WB0gbMO19+3QK8yxsDy23n9OW1b0DNme2okVVC7MHFluMW25Ull4qKE3BN9hfcjYX3sMFaL2TZ2zpQ3qfX6HAy1CdUHQt+UpxbZB1eFo6tIO9/EOZ9cX2rM7kN+Ut9thMFgFRdFyQgcjtz6bYT87dtWUaZSStcoOk/7PUEFX03w7+HTxWx67NVCbVTPJweKVaV2B5LoMSTJl1mpvpDZS7IbcEZop6jqVD15e/LFP5mzTSJ1ady9lhUekZYZsmXLbQVuyQOd1q8SyeQA0j0tvjh2hdt687RJFGp1IZjxnrXeUtZWLdedvzvhn7EOx5iVERmrMsQvwUaVRIK9u8knwrc/VO5Sn5gNR2tqYdAHnJDZUujzdmnnIGVpuZ4jU2mxzlfLzSOHEkvpC5LyeqkA8rncqHM9TgpnDsIqchMaTl3NVSEniBT8mbLKW20WuVAAXPtfDNmXtGjZbY7zLp0dmO0kJZS4VFSzyASkeZ2G1z0HlrmKqS31KTWFtswmWA5KbbUW216d1FZvcNo5WvdRGOMo4Y779q0+vnlIzyVAZ3XXMjZojsVLMTuYKfMbKi2h8tKdbOxWG0/BY7JJtcpO1sGsowIcSfVICC5KMV8EKUmx0rGlQIG1xyPqDhaXUU9oWe3szFsNUmK83Apja0AcZer7sEfUuEdAAOuC/ZJUxTs0VWnTQpxLjTgXqPiKkqPiv53GJVaQGOwDMAK5TMkEIe/O5yVZZ/YRGnp4q3EhTJadCPmcaUW7H/gScSMsylT+zuvU0m4ZCJSR5FJ/0SMNXazluG8uoTYM4OMMTAt1tTelTanU6rj8QNjyPMct74TOz1WuHXI9iUuQ3B/Ef64ZieJKcOGwhK1hJqCd4/iPZpSmp5UypUVXUpUExVqv8zS1I/wCUIxmObbqn+yelqFtTU+U1cjkClpX9TjMMR5XG4puS7msdvCiTjfsoWeYFZST/APArFl59gwaNnqhSpcQOsd3ZVo6OeA7DyO9/e2KwiFMrsnqzZJJjVKM6fQKQ6j/TDZnDNiq05l+oPrJQ1HaCVdbpTa/8sTatriQBvd6JuAg1ILtCAuPabHXJVSyJrsqE8t1bFlFJWPChKVX5FOlQJ8uXPEfJWUYcmQtTMWK5J1JDbrrwQlCSrTqt8RJPIDcAX5nA+rV77MqCoshhEyI6ClptxSgGiFEXBBuNjv54HjNTUdt6PCcVAU4rSUt7qUkK1p0rV8O56G+ww9Qtc2FrQPFROlQPyXZ5hPk2THpJjaJCnBKbU4paXUstEDbbSoqAG4JJFzsL74Bz+0FqlU9qAlTckNG6EBvQ1e5IJRzcV+sv8sI0iYltJNg0vmGx4lK8r/8AYwPadZQ0X5KyVHoDdaz5eg9cPFjXAY8yEhDPLET1ZtdFKtmOpVxbipC3S04BxVrVq67DbkOWw8sR6fBaDjjiQpaWxqJVsVb25e5GBQlLkvJSU6Gr2CEbBPt/rh2yhCoTaHZNRlp4iRoRFeUoJdJ3urSCQgbcrE8tueOTPwNxFbpIeukwt5ogJblNyzGepLSolUkuFoKV4nH09VMn5AOSlH6K5jBihpaodJYkUhKnalJQeJNbOtSlXspKF/KnmLjc772wo5uiMtpVOkVtyU9JGhDTbHBQGxyABPhQOgsBgOxXJtNpiY9Jaf4RV45TgPjP4UdEp9BuevliY+Drmdg6lfSRVLaSe07bgDS9/LefJWkM7N5WWl+rPpVJcSQW2UJClpIta4H8Sbe+INDzBV61M+3ApdNorCiG2lLJVM080AbApHU2t03OA2TezWXXov8AaSvG8LUOE2+8GzLVfoSdmx1UPKw88NKqA9Kbkz5dZo64TSQkKZeCEMMp+VKLAgXsLW/O+895ggJaw3dt3dw4qzBUS1cnWP7Ee7abb0wxqhG+yFT5sngxojanXEqBuUncAHpv9dwBucCf0d59SzHnepyXCEU5KxKkcNASXze6ELVzKAE7J5b3scVbm3OblcfMKMpQprSgV76OPbYX8ha9h0uSdzj6q7O6RQMk5WblUlDNH47aH5rrjy3lO+EGyFLSOnknFWjpzGLyalfO9NV7ah5jg/VvmUx9qsarVjJdQiUCmPP1Oop0BoqSjSLW1FRIAFyDv5YoijfouVGMll3NtchQeINmWLyHVelzpSPzOLgqnaXGjx35Pf8AuSSOJ3h0jXYi6bAmw29/bFM5q/SRjSu9wkQ5FT4jSmOMt8tEgi3xIAV+VsOula4kNzIXzoic0AnIKJlHstpNe7Qn6VT4r79IpCwZzz0pt0SV3IQz90NKQSklViSEJVve2PqSUaZR6CmUtFmohUpOuzYec07qI+VIAPskbchiruzww+yDKdMpkWlqn1qex3+WAqzbK3BexO5OlKUoA9DvvhC7ae0etuZUFKmTgKjUXFNqZbSEpZZ5rCQOQvpTc7myvPHi+zbN1K4I7m7sgEi547WVZy7RINSfWsUamTEvNoSnd0oN9dj1OkAX+EWHncvUc3Z67TI6hNCaVl6c7qUtts3dSkmyQficsTy2BIHK21fZVy/NrFVZh02juVaSPEiOASk/rLtayR1uQPM4uaF2U1KtKQ/nbMwisMDxxIgA0pHJCE7JSOg2/ZSeeAzROsGs2bT91TdLLE045c+AS+tqFTKpTG+9txotKVrj0yKO9SDYhS1uaPAlSreJRVtYDkMEMs1GI/OnZipdFCWypWlcx0OOvKUr8AshDdzufETyHUhUr9aertUcyZlOkN0ihtLIeQ24C9KCTu5IePyi17GyR5Xwz5OMFytBpoJcp1IYupSAQmS6ojZPU3tYE723Nr2EyqaIoydTby+Svo6SpdMC5ws0aDipOd4ZpFOqr+YXUcOpRG3WWEW4jzoRstIHwITc3J2PIDyTeyGg/alNzHJIKO7xVrSSDZadifysPzxD7TahLzN2hTVyy8GlvoZKUJNgAkCw9OmHDJNRXlHJdflPpYPe4r8VsBRulPD+G3pt63wMh0VMBftOsgOaZnukIyaDzSlCKz2SQwm+pdWftbn/AILOMxkxRp/ZXl9sGy35UuR9LtoB/wAhxmKbb3dbevWb1ceLco2TE99ypmqmjdTsESED9ZlxKz/l140A+08nwFIuXopKbDmfT/8AGfzxx7MKgxBzPFblqAjSFGO9flw3EltX8Fk/TEzLlPlR5lXy8o8OZDdXw78g6g6k/TU2R+/gcosTwIKDIQGRyDdbxQuWH8wbo/xPjuB1sL2H0viLKy/LpzIEhhV3rAKW2b+dh74L0jgKrDM6KCzT5DxYfbUd4ilXBTfyIN0n0t0w8VuguSKG4yoBcmKgoUQLFTrRsfzTY/XA5KowObHsRXQQ1LTP/wBtqR4mUFUtcJ6c8yy1MbDyFODUNJNrm3Lked+W+BeZKDOgzG3XTxmXweG82QptYBIOnlyI5bWw/QXE13JDTikl1+jv8NTaRdSmHDew9lBQ/ewst5yqFIq8tqIuPKhPLWe6SWwtpaVH8J5H8iMbhlmc42zIWOkKWnjhbhyBQdjLj7dPTU3lsMtLc4bWs2LhG6rDyF9z5m2GBFQoiGe8SH48qenS2hpvUGdk2CibAq+nM9cCaxXJNaqRkTbtO6kcKO22EtNteSR0A6ADzN8HMv0iEpp2q1c8GlxDrWU2C3VndLSfU/wFycFmxFl3nwHolqDC2WzG3HH1QWpTwzKMt5hp99e4W+2ClHkEoOw/InDJl7LxmNKzHm1bjsZhgvxaffSXk3ABI+Rskj1Vv05+vMNpAzNWYLKXJCj9m01XwIHRxxPMpGxAPxHc7bGSy3WmsvvVZ281VWdU0+p7TYIQUm+/mbb8ha2J8012YWmx0v8AwL6COn62QuP6X038T/FJ0DNNq3WJZg0qKNKyR16NtgczawAHL0G+AjuX81dosoQ6HR5MWkIVZviENIUOilLVYE+3Lp6sLOcpkRhhimxqUhxlBQ2EhKlN3O+krHPzI545xouYJdRAdW9OqC76uI8bR77WSL21WP0wBsnVZttcaX2fd6qVdFJUNwF9m8P7pyS1VezCZlyCqc9VKM4iKdS22iqR4h8psnSfztj6AyVlN2TlaKipujhd1TLnSnTZRc2JQkeVhpAHIYpnM1I+zazRqHImwzCDwdloLiFvISi61A6SdrJOLNzfWe50s1p5zSzChKLbSja6tIJ291No/eOLdHMXMxvPcvhOlaeKKTqqfxKoHtNrKswZ0muPawyzZoJQdhb09CcCaLDifbNLSrSpp2YylR80lYvjtSnYUkSpNSZlvPOErAZULFRPzEjYe2B8lkq4r0dBZS0QuyVE6TfbfzvhkH/qpjo7AOvqvs5osyY7YjrZE6ooSxGfcVZCUkWVvbY3BAvyJws13sFpeYc5iZXM0MsNCOhIgRQFvosSVgkmwupR3sefLCB2e9tMKaqHTK0oxHb3EsoS4ltxRuohJtpCj4jzsom2xsLpl1Ts+yLEfrLtcjyH5LRBS2oFSidzpA5HC01THHYHVFjge+5vcfeSyC3QMpH+zeS6U3osDMcQ4UG3++eI1E+YHLkLYpztQz6/mqrJyllCTGQApXe5kZIbZSAPFZfPSBe6uvK5vbCvnztqqFd7xS8uRU0ikLJB0/4rgPMqV6/15nEDLmjKlBaqP3BmTQXkh4argKshJHUEhRI8rYy+Z9rkWGwe6o9H0Ecr8N9Myd3dxRWk5Fdap8eVlDMJl1VlxTcyK6lLTLovslBUbOgi9wrByPCaoFReVIouZYD015PDhJhBwqN9kNuBWkj+PLniAMyOsMoEzLkmC4tCVLeZStPIeEnawAGwA38788F4/aBOShpxivhw7HTqWhUfzItsojbb1OF5W9YbOFwr8ELGxgtcGm5Fjv4X4JaqE2I23U50dLkiTHdPFalRuFJiLUSBqF7EX21C9jsbXFxdSkPJyE4/IWAuQdKUJ5DUoX/MavywfqmmoVph1d1vVCHNhynSQVOrSniJUbXF7229BgbXqaatW8tZRjmwdcbDtvlF7En2u4fpgIa0SNA7+SHXuf1Rjcdtt177VDzwUQKTl2kkeKFTGlLSrkFu6nVX9fvE/ljMDO0Wpit5hqFQY2ZU8QhPk2Nkf5QkYzDsLbtulKuXq3hltAEsUpV3wN0q+VXrixa1MDGaaHmtBAZrTARJPRMlBCHL/vBC/ZeK8hFSUuyHiST47nqb4cMrIOasrVLLblzLReoU8dS6hPjQP22wberacdmAvc6ac0CAY6fq9uo8FEqWrKeaH232A9DfGrhqNg60rcA+ovsehGLfypnPLmYi1CltS2J76AUySAW3tAsNQ569IsfPSD71ZOSvO2VG5IAVUaanQ75qT5/mb/vHywBy89Jh1CM5GLxW2oOlN9tQNwfTCVRA2eIh2TmrlI9wkwjQqwc2Zcm5CzBNhB1DMaa2XIz6VkIdbWRvflYXJxXdVU5IeSlRGsEXWEjUTfbf6YvDN9Mq2bqXTIzNPXpjshSy4koQ0FjUoaiOV7WxT4oUuoVlVKYjq4zaylQJsE25qJ5ADmSdgMe6MqA6PE/Xat11PI60e5bU6hyamtp1RbkuvL0ttqTqUs731EHwgAX36emGU0dzNdWjUXLzzqqJRWw49JS1dPEPxrA31LUrZPokdBherdaYpUFVBoj6nWySJc5I3eva6G+RDew9VW3sLDHSDnbNVCovdqFHepdOQdS3ko3W4dta12sVdB0HTBphM8YmWvsv6+y5GYYxgOzUi+fAe6sc5dgwXWH6vHKpBT91HddKUso6KdVzKjueY9TiV2g1nIPcYJVV2HJMaMlkw6e2S0k3JJSo25339cU1TJVZzjmmlQanKm1VcuW0zwlPKJWFKAIBvttffpj6VqtDoGQihnK3ZbFq7rTKnnJkkoDTCUk3LjztyTYE7dLYUZ0OS5r5Hm43J2T/AJHmOqbhtxy5fTxVFTO0hEenrjUjL0ZpkkDvT6CtXpvsAfzxERRu0nMtKcqLVOqyqUlJWt9totMJSNyoq2TpA5nlj6ByZOg9qFIh50rVNpcqVFDrVOpDSimJFUlRGpYNwXD+IpsE2sL74CdrNQ7W63k+XALGXhTZbrbDrdLfWt4NqWlKUeMC6Sq2ojz5ADFSKlijyAzUas6SqZu09xtwVXdm/ZDnetViBUU5bqTlKUsF550JZDrXMpSXCL6gNNxtZWJvbLl/tCXmxpFboz9PjVRfBp8OM8JKVgW+7SUc13sTsDc+WLwzU44mg0ePPzjIolIpjYTPfjOlh2aUoSkNhY+FOyjtdW4sOuIcftXplSo0zOyYKlU6htPNUvjklxZCUpW7uSQVHS2Lm9tRJurDWEEqWXOAudqqav8A6PPaFQcppqpgRzGbQX5ESM/qkNJAuVLFrKIHRJNt/XBrKnYbS6jkKJmnM+b6bQaHKSh/U0grcVe4SlxayADe/hAP1wb7LM6ZhpGX8zZ7zdOlvu1lCe6xXVHSEC6UFDfQKUsISBzAPnfDpTmstwcu0nKAjw6ivL7SJMeNJXpSp0BQDzqQCLFZUbkKCSeWwx4tC9jebqv63+jr2f5eVQ65NzrKZy7UVlC33koZWDw1OIUklPI6bWKb7i2HKqZL7Eci5BjZsl0eXWqY+WxHcddcW7I130kJJTsbE8htihc/VnOfaT2hRqLmZC4r4lJjtQmz90wlRF1J/ECnfXvcDnbbDF+kHmpdZk0LKNOSsRqeyHEx2gT4iAhpNhvcIT/mx4tB1XGuLQcJVtVzs+yIYUWtVPKL0KI22FN0CmROK644Rf75TV1LVa3h1BCd7knFfdp3apHjQqfQqLkmTQ7JCk9/hJjWsAEISCnxJSTc72JA5jmdyNM7TDAZkZprkanxo6E3ZLDa5a0Af7VZ8LYt1VdXp1wldtHaVHz6qDlykATRFkKfckIBKNekpCUdSLE3PXbnbA32IwuTdPjYRIz7881XjMfNaeJUEOVZtKVqWqQl0gajzJN7G+NmJxzDAqLMllpVQitCU3KbTpcf0qAUlVtleFV78/DhhfotXbpbLUikutRUpsJFRdUGx+wglN/+HC9DVS4VTQuHVHo85CrpkKaSphdxYp0gbC23UYTZKHXyz4f2yvvpXtwua7snXER5X+7Lp4pr4dl5ccUooUp99zQpOkNISwgG48hucQcuSUrkZjzm4Shhlv7OgKVz1uJKSoeoaDivdYxArctxlgJbmt1CpzGxCZRGY4TcZpW6kITYeJVwDt83U47Z7day3SIGUY6kk09JMspOy5S7F0/QhLY/YPngDGbtTl53KaleJJcbtG5nyt94pLnVWQG5MZp6zDziVLR0WU30/lc4zEZCIjklJkrebYsSvhpCik2NgLnqbe2MxRbZotZQZ3ukeXEqQ6wVwypoXSVj/L0x3o9Ulwq0ioRrxXWVh1vh3AaIVcWv0HljllyopiyOC8Eux3SApCuh5XGDxgw5PEUHeE+hWkti9iB6HcHAZXFtwRkqNFEyfDIx1iNQmSW6xlbMEbNNPaQKJWb95jAXTHd/2rdvIFWoeaFjBSp0KBQKi9LiSAzCeQiSxbctkquLeYBG5HQjzxFysiEKM5Saw9xIk0fertfgKSfu30jzRchQ6pJHliZAdvHkZBzSERpca6qXOT4kEEXSgH5kKG6T1Bt0GJE5xi7dmR7t/gq5p/w5RJhydmPvr8qa7meZnNl51ch5yS0rhyo61lQQrkCAflPT8sDp77LUFyE3RJcp1aAiQtT/AAlSQOSDpGrSPw33tvfawRuNWqPmiI9So6lVYeByLa4lo8rfMCBsRz26jDtWc+d3AD2UXI7oN1IdcUhSSfdOBFpicOrFweKVH7OwC/t3KuYOZnjIMSmU2k0mRyRpjhSyfLW5cg/XBSPUDPRUalW4jzjdMat/fFlWp9V0oTpOw3uo+iTiXVaH/biQZzdOZo0stlSH+LdmUoH4VbeE+vnztfGubqDmR6kQKKqPp4KA5LkSHUNJLpGydSiNWlOlN9/mw410cjhsO3PT3W4KuRsLm2z7hn5ZHiF37AaTKNbn5jKP7shpUNqwBUXFFJUQOY0pHP8AW98Mef3qct2c5mvtCqRirKy3RoC0M3R8rZA1FXQXUBvis0RazT6SmlKzlToUBKioxosjVqJ5lWgWUfUk4Gt0KBT5CJTOZ2VPp8SDHaWtxJ9zYA+xOKn5DL6+RXzrujprXINzvIH99k8UDs5y/luG3XM3VQxGH0h5um94KfCdwlemy3FW5hIA9cFqX2pQq9meFT4afs3LFKQuY84tOkL4Sfu7pGyUBRSQkXJVpxV8aPTnakHq05UZ/EWPEskAknmpZO/5j3xkuLDZmSuPPjxILqrGLCOtTiEq8ItcgcgfETv546JRfNcNG7AMFuOf0Ac11zxmCZnvM8yc0uQYJc0xGDclLQ2HhHIm1z6nDDkPtJVkilOUKuUV+VCK1ra8AuNViUFKwQoX333F8AXM8VZiOmDQSumQGwAhDdtavNS1gXUT+XQYByazWXXOI/UJK1XuCpwm3t5Y61z3bAB5rL44GZlxce7L1BTtVu0uo1rNVJm1uM7CokSSmYmHYlTui5BUTbUo2sOQF9hzwPclZkzLXXM2tTmKPKWQIuqRwQpKRYIQVcwBzJNiT9MCIlRmTEtmPQ2JL6EgGS8FOXI6nUdOO8mkSJZVPr9UQhVrBBVc28h6egGMPlIy0PPyWmQwh2IXcOGXn7IvO7RaxKr1Om16msPVKmFXd3YlkFYKVWbWE+FSdRBuN7FQ3vtxpCc1tVZeaHsvy59RU4HGpMhK22m19DpGnVboL6QOhxzy7ErNRcLFFkORIrW65Liw0hseZV0/O58sTKq2ZUpNEpcmXWqgoWXIWSoKPkgE+FPmo7+2BuqHA4Rb76c02zo6LD1zyQO4eW/kvKvU8yZofDWZ80RYcYKuphpwKCf/AG29ifc4l02NTactKMt0x+ZJHhM6aOv6jY2H1vjWFlJzKkhcmpQUTNCAS9xNLTSuoGxuel/Plhgyt2jMxn0ogZOkTCFWAbUpxSz+yBfCM8z3tPVDEPAD3RoXtYbkWPHP4CG5miuZbgJrFZmLfqTvhitLPI/it0SP54Wsk5eGZZUqqTbM06A2p6TIX8N+f5ny8vcY75komas05pVIzEw7CdeXYNOJsWWwbWCAbpAuABzJ253w2zGo9eixslUBxEGh00d5rFQO4UQfEpRHxWNgAPiXYDYDGwHRxhl+0dSNAPuQ4oJldPJcDLjtPshOVVMU0y89Sm+GxFUqPRmXBcrf58UjrwwdZ/XUkYUKgy9VZbcoqK+Ju4lSrKSfW/8APBjO2aotQmswYbCo9KgIDEWPqF22wb79CoklSj1UT0AwAYksrjvBxdnEkBptLd9YO5UpXpt58+mHIm3OMrc7hHH1LT396HTUJaVw1I0i5II/ljMbznG+FpKACBt74zDgCiPkuUOQobb8sEPtWYgpUXioiw33uPI4Ftb4lmYpcZuOW2tLaiUrCAFb9Ceo98cc0HVchlc3MGyaqXVzUEpYZUYq9d0hSvDqtuEnpfFmQ4cOv5eFBrSo7VUiItAkOrUAm5uElX4CeR+Qn8J2pF9cuNwGXlHS0AtoagQkK8W1ve+GhvNDqw0/JcWpSAOtzytdPrbmDtiTVUzrgx6L7TovpGOWIxVJsRodnL7knePVm6uP7L5maVTq/T3CI0k3Cwsb8/PkSOvxDfnY+VM+VCoRpNMzFUssJejp8TdTQpCnE/8AqIUboUD6flip3Z9KzjCZpmYHhFmsoAg1ZAJ0o+VLlt1N/wCZHS42wPlVOq5cls0nMyCh1kh2JUmyFXHyuIWLhQP4hcHqMKOpBIOzy3cRw4JOsjMTu0Mth9/f/atKTVYCk1CJENPgqfaWRLhNgsquNiQRpCkkJuQBdJV5YqGKgTKZWJlWrJiPwXOE22tptQU5oWrTuLm6kBNk/ivyGG2o5trs6nSJMllvMaUNp4bjKgx3fb4nGkCyrja+6cVhInl9RW5TYi3CApZXxEnysfELm3X/AK4NQQYcV+H3NTqtz7AtunGkZYmTszmlqqJjRDCRKRLXDa8a1to0pFwARxHAkkHkCee2B9Vkml0GlT49VUqbMKw7GVCZT3dTZ0rurTvddtPpe++BtKbj1HwORoTLgAIS446UkX2312G/nb3wVl5YlQ0JfdpMFTB5qCnDb1Hjsr6E4edI1rrPSn4kzm426LhOr9Vp0CDJbrsOWqUyXVsstoKo5CiNDgKNlG19r7HD7Do7Qr7EJ6tKSyqMt3jrhRBxFpcbRdF07IPEuNW507E32U4mTZU1lLsanUtxKxdtZU7oX9de3/d7Y5R4KYdQVTaxRYFNmWs0qSp8NK8gVBeyfXl7YCZYnZN1HctspJi4NOV085flyag41H+3YbHGYeWlblKjpBWmYGEoN0XTqSdW/I2B2wMr06RGy27VmamTJbfW3Y02OlpaRIWyEpUE312QFkcrE4EsUuqmpKpn9hqaqTp1klyRp0c9evi6dPXVe2IsxbDk0U2mZdplSlA3X3cyFNoPWxLm/wC1sMYaWYtB5aLbqOYNLnZLhUcyVpqixKiMxxnnH3HEGE2hHFYCbWUpOiwCr7exwcbpCX5lJMiuPWlxnHX31xoyQVJjpeAbKh8N1aCpW1wT6ANIy7IbaW49SqU0lI1LUlbuhH1K9/8Au2IMeiOS21PJp0JEdsWC1rdFh/x2SPcjBBJFa7bcggtppnmwBPNNMuMpqjTTJzJOLEKc43ZMJkNJbQ+20bgjZ0pcUsDlZHrtrXY03JioaaVmNcmZMkGMptiO02CUjxgkC58SkAdNzhDqs6JEJbTFhPm91aVOlJPvr3P/AHfHsZ+RGiN1RdOhR0rJTGBU4XJB5K0JKjZPQr5eVzgghu3TLuGaxI5zX4XuzHEmy+gl1enSlQGp6aZUHWm0/wB9ntAMgAfFYDTqUbkEgkJCfPBDMmcK0iM1Q8pT8sLkvovppjSllhHVxak2QkDoLEk8hiq6bnyuw4TTrATl8KbUX3HFh3jX5KShYs2ABa/LyBxGptUrWao0qi5aV3KnLUXatWn/AAFwE7612uAeiR4lcgOmI7KJ9+A5feCoktcRbP1UPu82r1f+zGXXFSpqlKVMnqc2Rb43Fr5CwJueSRcC5JOOWcazBy7SxlTLylGO0sLkyraVTHQLcQjokbhCeguo7nYvV67TsoUE0PKbTgQ7/wCamuN2emLHmPlQOYR9Tc4raQ3Lkr4ry0h2+rxrFz/ritFHitu9Vp1qdpv+x8lHddUmOvUrZzTcWFyBy3xEeXwwlINz19MSZTji1uAtagfEVAcv9MDgpHzlV9+X8MUGhR5pDfNeKUSCeuMx3hQpFReSxFjrecsTZAubDck+gHXGY8ZGtyJQWwSyDExpI7lGSb88baTfGgO3Lnjsw6hq5W2HLggAki3rtjZQmLZtZatqF8dRIUhPhUqx6dMR03WoAWHvjZYKTZQG3ljBCZZI4DIphhOcantSFpcU3FJ1FPIG/hweo2bnVxTR61Abq9HUSoNKOksk81tLG7avzB6g4S4VRk07VwdKm3E6VtrF0rx2iVt+G8haGmdAO6LGyvffCjoDmR4K9F0lEWtbKSN+XgPLxGxWFEy9VaA8K3kacurRGbuqhqGmXGHXUgcx+si6T1A5Y8drWU8+IKarG+xauD4X2EhKFn9ZGySfVNj+qcJcfMTlPmIkRHX2HArWlSHDdCvQixHuMMrucqNmZPCzRS25jxFvtCIQxKHqo20ufvC/62APhJIc4Z7xr8rzmxEkQP8AA6Lqxl6pUSY5LpoW4pLagJkQ8RPL5kWukEbG4tgKZdUp7BVCnSEX+NAUdKj1BHL88MFKoc6K83JyTm2PLUk3RCmqEZ9PoAs6VfuLxMq2bq3CeCM55RUDyLyo2kr9dWxPvqOOXcDoHevIoeKRmRBHd8Jcy92gVfLcwSTwHY7ivvoakgIdHn4fhV6jFw0Wr5a7S6cIz7KZEcc2j4ZMMnqk/wBeR9MIMBnsqzGo99qtSoa1fibK0A/VJ/5sdpuVsuwpLFTy52hwUPR0hLehIQrbzGrr1vhKqjjkNwCx++x/i82V2eI4gm6rdntYoEYwKhm3g5PV94hYN3nf90lrqr66RzthZn5jptChlqDH+zaaT4UA65Ewjqo9f+UeuO2Yu0t/MlKp1Mnohd8gqcHfELHBcCgmyii97+Hle38sLEqkZXceEmrZheqLygCsJLbSfYeO4HsMchie4f5/Ie3qc1l9QbZG6BVrPM+rvi5aaZbN2mANSW/1iT8SvU/S2IkyqS6vFjstMSZDreriOqcKkqudgE/CkD053wf+0ckU9ZEamJe9VLW4f5D/AJsGqdWa9VmAjKeT1IQLhUsM6Ej3V0+q8UcYYB1cfPJAb1sgLS/LhcoNlrLEWM0ZVahmRMWklpmWotsM/rlI+8dPoAlPmo49erFMplQ4sNDtZrCyEJeWkK0HkEoQLpQB0A1EemJU3L7Iu/m/NbIPNUClWeWfRSwQ2PqpR9MQ3c8x8vR+FlSkppSFgp74SXJLg5H74gafZsJ9zj3akOZv6LQphGO1kPNTF5YLavtDPk9ca33qaQwsd5X5Fwm4aHqu6vJOB9X7QnJnd6dT47UGkx13aiRwUoSfxb7qUeq1XUelhthQm1CTOc4rjqlEqvboCev/AF547shiylLALnQ2sMMCEW7XLYsCqDDaLLjtKJSnJEj+9LaPdkWJUk7C9wOu+A0h5apCkLJIvZOk7emJ9TTKpLrMZ9pKVBIXw1EGwULi/rbocBleAnVYi98GjGVwlKuW5232ozGq9VkU1VFjNqVDbu68hlsXVb5lkcwn12GAjiUXOlP1xu1Okx2nm2HnG23hpdSg2CwDcA+YvjjrPU401mG9glJpjIBckkLrFnPQVL4S1JC06FgEgLT5G3TGYjqVfGY0Wg52WWVEjBZpWoO+Pb3xmMxpCBW4VYXG2N+KVDSbHGYzHCigleKJJ3PLHZUtbrLLLgQEtXCSEAGxN9yNz9cZjMcstYiNFyQRquo2GO7qmAGlMuLUspu4CLaTfoeotbGYzHCERryMl0ZecSdaFqHmMMdL7Qcx0McKJU5CYx5slZLZ/cN0/wAMZjMAcxrjYhU4pXsZdpR2L2lx3gpVUyxQJqVbFSoKUKP7zZSccZWZciyN3snJRfnwJzyB+R1YzGYA2Bt8rhOyVTsFyAfBRvtbs65/2ZqHt9pG3/68e/2lyNGH92yY26ocjJmvLH5J04zGYL1A3nmkvzCNGN5LU9pvct6RQaJTiOS2oSFLH7zms4D1jPlerzajUKtIfAI0tOLUofQfCLewxmMxtsDBnZLy10xyvbuQJTrsghTjpPkVG+JC5UmXwW5EzUiM3pZS5dSQL30gdLkn0xmMwSyVEjtp1Wg0lOpSQLHcgbc8RFvFSzbz2xmMxoIbzoskqcCwl3UFAb354x5xvWA0XC2LX1cz/pjMZjQ0CHJ2XELxx7XdKAUt3uEE3tjlzxmMx1YJvmvBjMZjMeWV/9k=';

// One shared design for every email.
function emailLayout(title, body) {
  return `<div style="margin:0;padding:20px 10px;background:#f3f1f2;font-family:Arial,sans-serif">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:440px;margin:0 auto;background:#1a080b;border-radius:18px;overflow:hidden;border:2px solid #d4a43a">
<tr><td align="center" style="padding:24px 16px 14px">
<img src="cid:twofc-logo" width="96" height="96" alt="2FC E-SPORTS" style="display:block;border-radius:50%">
<div style="margin-top:12px;color:#ffffff;font-size:22px;font-weight:800">2FC E-SPORTS</div>
<div style="margin-top:4px;color:#f5c451;font-size:14px;font-weight:700">${title}</div>
</td></tr>
<tr><td align="center" style="padding:6px 20px 24px;color:#eadfe1;font-size:14px;line-height:1.6">${body}</td></tr>
</table></div>`;
}

function otpHtml(title, otp) {
  // Hidden first line: the inbox preview starts with the code.
  return `<div style="display:none;max-height:0;overflow:hidden">Your verification code is ${otp}</div>` + emailLayout(title, `<p style="margin:0 0 12px">Your verification code is</p>
<div style="background:#ffffff;border-radius:14px;border:2px dashed #e11d48;padding:16px 8px;color:#111111;font-size:36px;font-weight:800;letter-spacing:6px;-webkit-user-select:all;user-select:all">${otp}</div>
<p style="margin:14px 0 0">This code is valid for <b style="color:#f5c451">60 seconds</b>.<br>After 5 wrong attempts it becomes invalid.</p>
<p style="margin:14px 0 0;font-size:12px;color:#b59ea2">Never share this code with anyone. If you did not request it, ignore this email.</p>`);
}

// Code first in the subject helps Gmail offer its "Copy code" button.
function otpSubject(otp) {
  return `Verification code: ${otp} - 2FC E-SPORTS`;
}

async function sendEmail({ to, subject, text, html }) {
  const response = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${resendApiKey}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({
      from: resendFrom,
      to: [to],
      subject,
      text,
      html,
      attachments: [{ filename: '2fc-logo.jpg', content: LOGO_BASE64, content_id: 'twofc-logo' }]
    })
  });

  if (!response.ok) {
    const details = await response.text().catch(() => '');
    throw new Error(`Resend email error (${response.status}): ${details || response.statusText}`);
  }
}

function normalizeEmail(v) {
  return String(v || '').trim().toLowerCase();
}

function validGmail(email) {
  return /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@gmail\.com$/i.test(email);
}

function validPhone(phone) {
  return /^\+?[0-9][0-9\s-]{7,18}$/.test(String(phone || '').trim());
}

function normalizePhone(phone) {
  return String(phone || '').trim().replace(/[\s-]/g, '');
}

function randomOtp() {
  return String(crypto.randomInt(0, 1_000_000)).padStart(6, '0');
}

function hash(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function randomToken() {
  return crypto.randomBytes(32).toString('hex');
}

function now() {
  return Date.now();
}

async function sendOtpEmail(email, otp) {
  await sendEmail({
    to: email,
    subject: otpSubject(otp),
    text: `Your verification code is ${otp}\n\nYour 2FC E-SPORTS password reset OTP is ${otp}.

This OTP is valid for 60 seconds. After 5 wrong attempts, the OTP becomes invalid.

If you did not request this, ignore this email.`,
    html: otpHtml('Password Reset', otp)
  });
}

async function sendAccountOtpEmail(email, otp, purpose) {
  const label = purpose === 'EMAIL' ? 'Email Change' : 'Phone Number Connection';
  await sendEmail({
    to: email,
    subject: otpSubject(otp),
    text: `Your verification code is ${otp}\n\nYour ${label} OTP is ${otp}. It is valid for 60 seconds. This code was sent only to the current registered Gmail on your 2FC account. After an approved email change, future OTPs go to the new Gmail. No OTP/SMS is sent to any phone number.`,
    html: otpHtml(label, otp)
  });
}

async function sendActionOtpEmail(email, otp, action) {
  const actionName = action === 'JOIN_MATCH' ? 'Join Match' : 'Withdraw';
  await sendEmail({
    to: email,
    subject: otpSubject(otp),
    text: `Your verification code is ${otp}\n\nYour ${actionName} verification OTP is ${otp}. This OTP is valid for 60 seconds and can be used only once. After 5 wrong attempts, it becomes invalid.`,
    html: otpHtml(`${actionName} Verification`, otp)
  });
}

async function readBearerIdentity(req, res) {
  const header = String(req.headers.authorization || '');
  const match = header.match(/^Bearer\s+(.+)$/i);

  if (!match) {
    res.status(401).json({ ok: false, message: 'Please login again before verification.' });
    return null;
  }

  try {
    const decoded = await auth.verifyIdToken(match[1]);
    const user = await auth.getUser(decoded.uid);
    return { uid: decoded.uid, authUser: user, decoded };
  } catch (error) {
    console.error('❌ AUTHENTICATION ERROR:', error.message);
    res.status(401).json({ ok: false, message: 'Login session expired. Please login again.' });
    return null;
  }
}

async function findProfileByUid(uid, authUser) {
  let snap = await db.collection('users').where('authUid', '==', uid).limit(1).get();

  if (snap.empty) {
    snap = await db.collection('users').where('googleUid', '==', uid).limit(1).get();
  }

  if (snap.empty && authUser?.email) {
    const direct = await db.collection('users').doc(normalizeEmail(authUser.email)).get();
    if (direct.exists) return direct;
  }

  return snap.empty ? null : snap.docs[0];
}

async function getAccountContext(uid, authUser) {
  const profileSnap = await findProfileByUid(uid, authUser);
  if (!profileSnap) throw new Error('2FC account profile was not found for this login.');

  const data = profileSnap.data() || {};
  const currentEmail = normalizeEmail(authUser?.email || data.email || profileSnap.id);

  if (!validGmail(currentEmail)) {
    throw new Error('The active registered Gmail is missing or invalid. Please contact support.');
  }

  return { profileRef: profileSnap.ref, data, currentEmail };
}

// ==========================================
// ADMIN PASSKEY / BIOMETRIC UNLOCK (WebAuthn)
// Fingerprint/Face unlock is verified by the device authenticator;
// the server stores only public credential material, never biometrics.
// ==========================================
const ADMIN_PASSKEY_RP_ID = process.env.ADMIN_PASSKEY_RP_ID || '2fcesports.cyou';
const ADMIN_PASSKEY_ORIGIN = process.env.ADMIN_PASSKEY_ORIGIN || 'https://2fcesports.cyou';
const ADMIN_PASSKEY_RP_NAME = '2FC E-SPORTS Admin';
const PASSKEY_CHALLENGE_TTL_MS = 3 * 60 * 1000;

async function passkeyAdminRole(uid) {
  if (!adminAuth) throw new Error('Admin verification is not configured on the server.');
  const user = await adminAuth.getUser(uid);
  if (ADMIN_OWNER_UID && uid === ADMIN_OWNER_UID) return { user, role: 'owner' };
  if (!user.email || !user.emailVerified) throw new Error('Please verify your Gmail before using Admin access.');
  const snap = await db.collection('admins').doc(uid).get();
  const d = snap.exists ? (snap.data() || {}) : null;
  if (!d || d.role !== 'admin' || d.active !== true || d.status !== 'approved') {
    throw new Error('Admin access নেই অথবা account inactive.');
  }
  return { user, role: 'admin' };
}

async function passkeyBearer(req, res) {
  const match = String(req.headers.authorization || '').match(/^Bearer\s+(.+)$/i);
  if (!match || !adminAuth) {
    res.status(match ? 500 : 401).json({ ok: false, message: 'Please login again before enabling Passkey.' });
    return null;
  }
  try {
    const decoded = await adminAuth.verifyIdToken(match[1], true);
    const access = await passkeyAdminRole(decoded.uid);
    return { uid: decoded.uid, ...access };
  } catch (e) {
    res.status(403).json({ ok: false, message: e.message || 'Admin verification failed.' });
    return null;
  }
}

app.post('/api/admin/passkey/register/options', async (req, res) => {
  try {
    const identity = await passkeyBearer(req, res);
    if (!identity) return;
    const existing = await db.collection('adminWebAuthnCredentials').where('uid', '==', identity.uid).get();
    const options = await generateRegistrationOptions({
      rpName: ADMIN_PASSKEY_RP_NAME,
      rpID: ADMIN_PASSKEY_RP_ID,
      userID: new Uint8Array(Buffer.from(identity.uid, 'utf8')),
      userName: identity.user.email || identity.uid,
      userDisplayName: identity.user.displayName || identity.user.email || '2FC Admin',
      attestationType: 'none',
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
      excludeCredentials: existing.docs.map(d => ({ id: d.data().credentialId, transports: d.data().transports || [] }))
    });
    const challengeId = crypto.randomUUID();
    await db.collection('adminWebAuthnChallenges').doc(challengeId).set({ uid: identity.uid, challenge: options.challenge, purpose: 'registration', createdAt: Date.now(), expiresAt: Date.now() + PASSKEY_CHALLENGE_TTL_MS });
    res.json({ ok: true, challengeId, options });
  } catch (e) {
    console.error('Passkey registration options error:', e);
    res.status(500).json({ ok: false, message: e.message || 'Could not start Passkey setup.' });
  }
});

app.post('/api/admin/passkey/register/verify', async (req, res) => {
  try {
    const identity = await passkeyBearer(req, res);
    if (!identity) return;
    const { challengeId, response } = req.body || {};
    const ref = db.collection('adminWebAuthnChallenges').doc(String(challengeId || ''));
    const snap = await ref.get();
    const ch = snap.exists ? snap.data() : null;
    if (!ch || ch.uid !== identity.uid || ch.purpose !== 'registration' || Date.now() > ch.expiresAt) return res.status(400).json({ ok: false, message: 'Passkey setup expired. Please try again.' });
    const verification = await verifyRegistrationResponse({ response, expectedChallenge: ch.challenge, expectedOrigin: ADMIN_PASSKEY_ORIGIN, expectedRPID: ADMIN_PASSKEY_RP_ID, requireUserVerification: true });
    if (!verification.verified || !verification.registrationInfo) return res.status(400).json({ ok: false, message: 'Device verification failed.' });
    const c = verification.registrationInfo.credential;
    await db.collection('adminWebAuthnCredentials').doc(c.id).set({ uid: identity.uid, credentialId: c.id, publicKey: Buffer.from(c.publicKey).toString('base64url'), counter: c.counter, transports: c.transports || [], createdAt: Date.now(), deviceName: String(req.body?.deviceName || 'This device').slice(0, 80) });
    await ref.delete();
    res.json({ ok: true, message: 'Passkey enabled on this device.' });
  } catch (e) {
    console.error('Passkey registration verification error:', e);
    res.status(400).json({ ok: false, message: e.message || 'Could not verify this device.' });
  }
});

app.post('/api/admin/passkey/auth/options', async (req, res) => {
  try {
    const options = await generateAuthenticationOptions({ rpID: ADMIN_PASSKEY_RP_ID, userVerification: 'required' });
    const challengeId = crypto.randomUUID();
    await db.collection('adminWebAuthnChallenges').doc(challengeId).set({ challenge: options.challenge, purpose: 'authentication', createdAt: Date.now(), expiresAt: Date.now() + PASSKEY_CHALLENGE_TTL_MS });
    res.json({ ok: true, challengeId, options });
  } catch (e) {
    console.error('Passkey authentication options error:', e);
    res.status(500).json({ ok: false, message: 'Passkey login is temporarily unavailable.' });
  }
});

app.post('/api/admin/passkey/auth/verify', async (req, res) => {
  try {
    const { challengeId, response } = req.body || {};
    const challengeRef = db.collection('adminWebAuthnChallenges').doc(String(challengeId || ''));
    const challengeSnap = await challengeRef.get();
    const ch = challengeSnap.exists ? challengeSnap.data() : null;
    if (!ch || ch.purpose !== 'authentication' || Date.now() > ch.expiresAt) return res.status(400).json({ ok: false, message: 'Passkey login expired. Please try again.' });
    const credentialId = String(response?.id || '');
    const credentialSnap = await db.collection('adminWebAuthnCredentials').doc(credentialId).get();
    if (!credentialSnap.exists) return res.status(401).json({ ok: false, message: 'No approved Passkey found for this device.' });
    const saved = credentialSnap.data();
    const credential = { id: saved.credentialId, publicKey: new Uint8Array(Buffer.from(saved.publicKey, 'base64url')), counter: Number(saved.counter || 0), transports: saved.transports || [] };
    const verification = await verifyAuthenticationResponse({ response, expectedChallenge: ch.challenge, expectedOrigin: ADMIN_PASSKEY_ORIGIN, expectedRPID: ADMIN_PASSKEY_RP_ID, credential, requireUserVerification: true });
    if (!verification.verified) return res.status(401).json({ ok: false, message: 'Fingerprint/Face verification failed.' });
    const { user, role } = await passkeyAdminRole(saved.uid);
    const newCounter = verification.authenticationInfo.newCounter;
    await credentialSnap.ref.update({ counter: newCounter, lastUsedAt: Date.now() });
    await challengeRef.delete();
    const token = await adminAuth.createCustomToken(saved.uid, { adminPasskeyLogin: true });
    res.json({ ok: true, token, role, uid: saved.uid, email: user.email || '' });
  } catch (e) {
    console.error('Passkey authentication verification error:', e);
    res.status(401).json({ ok: false, message: e.message || 'Passkey login failed. Use Gmail and password.' });
  }
});

// Turn Fingerprint off for one device (only your own credential).
app.post('/api/admin/passkey/disable', async (req, res) => {
  try {
    const identity = await passkeyBearer(req, res);
    if (!identity) return;
    const id = String(req.body?.credentialId || '');
    if (!/^[A-Za-z0-9_-]{10,600}$/.test(id)) return res.status(400).json({ ok: false, message: 'Invalid device.' });
    const ref = db.collection('adminWebAuthnCredentials').doc(id);
    const snap = await ref.get();
    if (snap.exists && snap.data().uid === identity.uid) await ref.delete();
    res.json({ ok: true });
  } catch (e) {
    console.error('Passkey disable error:', e);
    res.status(500).json({ ok: false, message: 'Could not turn off Fingerprint.' });
  }
});

// ==========================================
// ADMIN SESSION VERIFICATION
// ==========================================

const ADMIN_OWNER_UID = String(process.env.ADMIN_OWNER_UID || '').trim();

app.get('/api/admin/session', async (req, res) => {
  try {
    const header = String(req.headers.authorization || '');
    const match = header.match(/^Bearer\s+(.+)$/i);

    if (!match) {
      return res.status(401).json({
        ok: false,
        message: 'Please login again before verification.'
      });
    }

    if (!adminAuth) {
      return res.status(500).json({
        ok: false,
        message: 'Admin verification is not configured on the server.'
      });
    }

    let decoded;

    try {
      decoded = await adminAuth.verifyIdToken(match[1], true);
    } catch {
      return res.status(401).json({
        ok: false,
        message: 'Login session expired. Please login again.'
      });
    }

    const user = await adminAuth.getUser(decoded.uid);

    if (ADMIN_OWNER_UID && decoded.uid === ADMIN_OWNER_UID) {
      return res.json({ ok: true, uid: decoded.uid, role: 'owner', email: user.email || '', emailVerified: !!user.emailVerified });
    }

    if (!user.email || !user.emailVerified) {
      return res.status(403).json({
        ok: false,
        message: 'Please verify your Gmail before using Admin access.'
      });
    }

    const adminSnap = await db.collection('admins').doc(decoded.uid).get();

    if (!adminSnap.exists) {
      return res.status(403).json({
        ok: false,
        message: 'Admin access has not been approved.'
      });
    }

    const adminData = adminSnap.data() || {};

    if (
      adminData.role !== 'admin' ||
      adminData.active !== true ||
      adminData.status !== 'approved'
    ) {
      return res.status(403).json({
        ok: false,
        message: 'Admin access নেই অথবা account inactive.'
      });
    }

    return res.json({
      ok: true,
      uid: decoded.uid,
      role: 'admin',
      email: user.email || '',
      emailVerified: !!user.emailVerified
    });

  } catch (error) {
    console.error('Admin session verification error:', error);

    return res.status(500).json({
      ok: false,
      message: 'Unable to verify Admin permission right now.'
    });
  }
});

// ==========================================
// ADMIN DATABASE TOKEN
// Gives a verified Admin a Firebase token for the MAIN project's database.
// The token carries admin:true so Firestore Rules can tell Admin apart from Users.
// It uses a separate uid (admin_<uid>) so it can never match a normal user account.
// ==========================================

app.post('/api/admin/firestore-token', async (req, res) => {
  try {
    const header = String(req.headers.authorization || '');
    const match = header.match(/^Bearer\s+(.+)$/i);

    if (!match) {
      return res.status(401).json({ ok: false, message: 'Please login again before verification.' });
    }

    if (!adminAuth) {
      return res.status(500).json({ ok: false, message: 'Admin verification is not configured on the server.' });
    }

    let decoded;
    try {
      decoded = await adminAuth.verifyIdToken(match[1], true);
    } catch {
      return res.status(401).json({ ok: false, message: 'Login session expired. Please login again.' });
    }

    let role = null;

    if (ADMIN_OWNER_UID && decoded.uid === ADMIN_OWNER_UID) {
      role = 'owner';
    } else {
      const user = await adminAuth.getUser(decoded.uid);

      if (!user.email || !user.emailVerified) {
        return res.status(403).json({ ok: false, message: 'Please verify your Gmail before using Admin access.' });
      }

      const adminSnap = await db.collection('admins').doc(decoded.uid).get();
      const adminData = adminSnap.exists ? (adminSnap.data() || {}) : null;

      if (!adminData || adminData.role !== 'admin' || adminData.active !== true || adminData.status !== 'approved') {
        return res.status(403).json({ ok: false, message: 'Admin access নেই অথবা account inactive.' });
      }

      role = 'admin';
    }

    const token = await auth.createCustomToken('admin_' + decoded.uid, {
      admin: true,
      adminRole: role,
      adminUid: decoded.uid
    });

    return res.json({ ok: true, token, role, uid: decoded.uid });
  } catch (error) {
    console.error('Admin database token error:', error);
    return res.status(500).json({ ok: false, message: 'Unable to create Admin database access right now.' });
  }
});

// ==========================================
// ADMIN PASSWORD RESET LINK
// Sent through the server's own mail system (same one used for OTP),
// only to the Owner or an approved, active Admin.
// The answer is always the same, so nobody can discover which Gmail is an Admin.
// ==========================================

app.post('/api/admin/password-reset/request', async (req, res) => {
  const okMessage = 'যদি এটি অনুমোদিত Admin Gmail হয়, তাহলে Password reset link পাঠানো হয়েছে। Inbox ও Spam দেখুন।';

  try {
    const email = normalizeEmail(req.body?.email);

    if (!validGmail(email)) {
      return res.status(400).json({ ok: false, message: 'সঠিক Gmail লিখুন।' });
    }

    if (!adminAuth) {
      return res.status(500).json({ ok: false, message: 'Admin verification is not configured on the server.' });
    }

    const ref = db.collection('adminResetRequests').doc(hash(email));
    const previous = await ref.get();
    const lastSentAt = previous.exists ? Number((previous.data() || {}).lastSentAt || 0) : 0;

    if (lastSentAt && now() - lastSentAt < RESEND_COOLDOWN_MS) {
      const wait = Math.ceil((RESEND_COOLDOWN_MS - (now() - lastSentAt)) / 1000);
      return res.status(429).json({ ok: false, message: `আর ${wait} সেকেন্ড পরে আবার চেষ্টা করুন।` });
    }

    await ref.set({ lastSentAt: now() });

    let user = null;
    try {
      user = await adminAuth.getUserByEmail(email);
    } catch (error) {
      if (error.code !== 'auth/user-not-found') throw error;
    }

    if (!user) return res.json({ ok: true, message: okMessage });

    let allowed = !!ADMIN_OWNER_UID && user.uid === ADMIN_OWNER_UID;

    if (!allowed) {
      const snap = await db.collection('admins').doc(user.uid).get();
      const d = snap.exists ? (snap.data() || {}) : null;
      allowed = !!d && d.role === 'admin' && d.active === true && d.status === 'approved';
    }

    if (!allowed) return res.json({ ok: true, message: okMessage });

    const link = await adminAuth.generatePasswordResetLink(email);

    try {
      await sendEmail({
        to: email,
        subject: '2FC E-SPORTS — Admin Password Reset',
        text: `Admin password reset link:\n\n${link}\n\nIf you did not request this, ignore this email.`,
        html: emailLayout('Admin Password Reset', `<p>Click the button below to choose a new password.</p><p><a href="${link}" style="display:inline-block;background:#f5b301;color:#111;font-weight:800;padding:12px 22px;border-radius:10px;text-decoration:none">Reset Password</a></p><p style="font-size:12px;word-break:break-all">If the button does not work, copy this link into your browser:<br><a href="${link}" style="color:#f5c451">${link}</a></p><p style="font-size:12px;color:#b59ea2">If you did not request this, ignore this email.</p>`)
      });
    } catch (mailError) {
      await ref.delete().catch(() => {});
      console.error('Admin reset email delivery error:', mailError);
      return res.status(502).json({ ok: false, message: 'Email পাঠানো যায়নি। একটু পরে আবার চেষ্টা করুন।' });
    }

    return res.json({ ok: true, message: okMessage });
  } catch (error) {
    console.error('Admin password reset error:', error);
    return res.status(500).json({ ok: false, message: 'এখন Reset link পাঠানো যাচ্ছে না। একটু পরে চেষ্টা করুন।' });
  }
});

// ==========================================
// HEALTH CHECK
// ==========================================

app.get('/health', (req, res) => {
  res.json({ ok: true, service: '2FC E-SPORTS OTP backend' });
});

// ==========================================
// ACCOUNT EMAIL / PHONE OTP
// ==========================================

// Account changes: OTP is sent to the CURRENT Firebase Auth Gmail.
// When an email change succeeds, the new Gmail becomes the only active OTP destination.

app.post('/api/account-otp/request', async (req, res) => {
  try {
    const identity = await readBearerIdentity(req, res);
    if (!identity) return;

    const purpose = String(req.body?.purpose || '').toUpperCase();
    const targetRaw = String(req.body?.target || '').trim();

    if (!['EMAIL', 'PHONE'].includes(purpose)) {
      return res.status(400).json({ ok: false, message: 'Invalid account change request.' });
    }

    if (purpose === 'EMAIL' && !validGmail(normalizeEmail(targetRaw))) {
      return res.status(400).json({ ok: false, message: 'Enter a valid Gmail address.' });
    }

    if (purpose === 'PHONE' && !validPhone(targetRaw)) {
      return res.status(400).json({ ok: false, message: 'Enter a valid phone number.' });
    }

    const ctx = await getAccountContext(identity.uid, identity.authUser);
    const target = purpose === 'EMAIL' ? normalizeEmail(targetRaw) : normalizePhone(targetRaw);

    if (purpose === 'EMAIL' && target === ctx.currentEmail) {
      return res.status(400).json({ ok: false, message: 'This is already your current Gmail address.' });
    }

    const ref = db.collection('accountChangeOtps').doc(`${identity.uid}_${purpose}`);
    const oldSnap = await ref.get();
    const old = oldSnap.exists ? oldSnap.data() : {};

    if (old.lastSentAt && now() - Number(old.lastSentAt) < RESEND_COOLDOWN_MS) {
      const wait = Math.ceil((RESEND_COOLDOWN_MS - (now() - Number(old.lastSentAt))) / 1000);
      return res.status(429).json({ ok: false, message: `Please wait ${wait} seconds before requesting another OTP.` });
    }

    if (purpose === 'EMAIL') {
      const existing = await db.collection('users').where('email', '==', target).limit(1).get();

      if (!existing.empty && existing.docs[0].ref.path !== ctx.profileRef.path) {
        return res.status(409).json({ ok: false, message: 'This Gmail is already used by another account.' });
      }

      const direct = await db.collection('users').doc(target).get();

      if (direct.exists && direct.ref.path !== ctx.profileRef.path) {
        return res.status(409).json({ ok: false, message: 'This Gmail is already used by another account.' });
      }

      try {
        const authExisting = await auth.getUserByEmail(target);
        if (authExisting.uid !== identity.uid) {
          return res.status(409).json({ ok: false, message: 'This Gmail is already used by another Firebase account.' });
        }
      } catch (error) {
        if (error.code !== 'auth/user-not-found') throw error;
      }
    } else {
      const existing = await db.collection('users').where('phone', '==', target).limit(1).get();

      if (!existing.empty && existing.docs[0].ref.path !== ctx.profileRef.path) {
        return res.status(409).json({ ok: false, message: 'This phone number is already used by another account.' });
      }
    }

    const otp = randomOtp();
    await sendAccountOtpEmail(ctx.currentEmail, otp, purpose);

    await ref.set({
      uid: identity.uid,
      profilePath: ctx.profileRef.path,
      currentEmail: ctx.currentEmail,
      purpose,
      target,
      otpHash: hash(otp),
      otpExpiresAt: now() + OTP_TTL_MS,
      lastSentAt: now(),
      attempts: 0
    });

    return res.json({
      ok: true,
      message: `OTP sent to your current registered Gmail: ${ctx.currentEmail}.`
    });

  } catch (error) {
    console.error('Account OTP request error:', error);
    return res.status(500).json({
      ok: false,
      message: error.message || 'Unable to send OTP right now.'
    });
  }
});

app.post('/api/account-otp/verify', async (req, res) => {
  let authEmailChanged = false;
  let previousEmail = '';
  let identityUid = '';

  try {
    const identity = await readBearerIdentity(req, res);
    if (!identity) return;

    const purpose = String(req.body?.purpose || '').toUpperCase();
    const targetRaw = String(req.body?.target || '').trim();
    const otp = String(req.body?.otp || '').trim();

    if (!['EMAIL', 'PHONE'].includes(purpose) || !/^\d{6}$/.test(otp)) {
      return res.status(400).json({ ok: false, message: 'Enter the 6-digit OTP.' });
    }

    const target = purpose === 'EMAIL' ? normalizeEmail(targetRaw) : normalizePhone(targetRaw);
    const ctx = await getAccountContext(identity.uid, identity.authUser);
    const ref = db.collection('accountChangeOtps').doc(`${identity.uid}_${purpose}`);

    const result = await db.runTransaction(async tx => {
      const snap = await tx.get(ref);

      if (!snap.exists) {
        return { status: 400, message: 'OTP expired. Please request a new OTP.' };
      }

      const record = snap.data() || {};

      if (
        record.uid !== identity.uid ||
        record.profilePath !== ctx.profileRef.path ||
        record.currentEmail !== ctx.currentEmail ||
        record.purpose !== purpose ||
        record.target !== target
      ) {
        return { status: 403, message: 'Verification session does not match this account or target.' };
      }

      if (Number(record.otpExpiresAt) <= now()) {
        tx.delete(ref);
        return { status: 400, message: 'OTP expired. Please request a new OTP.' };
      }

      if (Number(record.attempts || 0) >= MAX_OTP_ATTEMPTS) {
        tx.delete(ref);
        return { status: 429, message: 'Too many wrong attempts. Please request a new OTP.' };
      }

      if (hash(otp) !== record.otpHash) {
        const attempts = Number(record.attempts || 0) + 1;

        if (attempts >= MAX_OTP_ATTEMPTS) {
          tx.delete(ref);
          return { status: 429, message: 'Too many wrong attempts. Please request a new OTP.' };
        }

        tx.update(ref, { attempts });
        return { status: 400, message: `Wrong OTP. ${MAX_OTP_ATTEMPTS - attempts} attempts remaining.` };
      }

      tx.delete(ref);
      return { status: 200 };
    });

    if (result.status !== 200) {
      return res.status(result.status).json({ ok: false, message: result.message });
    }

    if (purpose === 'EMAIL') {
      const existingProfile = await db.collection('users').doc(target).get();

      if (existingProfile.exists && existingProfile.ref.path !== ctx.profileRef.path) {
        return res.status(409).json({ ok: false, message: 'This Gmail is already used by another account.' });
      }

      try {
        const existingAuth = await auth.getUserByEmail(target);

        if (existingAuth.uid !== identity.uid) {
          return res.status(409).json({ ok: false, message: 'This Gmail is already used by another Firebase account.' });
        }
      } catch (error) {
        if (error.code !== 'auth/user-not-found') throw error;
      }

      previousEmail = ctx.currentEmail;
      identityUid = identity.uid;

      await auth.updateUser(identity.uid, { email: target, emailVerified: false });
      authEmailChanged = true;

      const newProfileRef = db.collection('users').doc(target);
      const changeEventRef = db.collection('accountChangeEvents').doc();

      await db.runTransaction(async tx => {
        const oldSnap = await tx.get(ctx.profileRef);
        const newSnap = await tx.get(newProfileRef);

        if (!oldSnap.exists) {
          throw new Error('Account profile changed during email update. Please contact support.');
        }

        if (newSnap.exists && newProfileRef.path !== ctx.profileRef.path) {
          throw new Error('This Gmail is already used by another account.');
        }

        const latest = oldSnap.data() || {};
        const updated = {
          ...latest,
          email: target,
          originalEmail: target,
          immutableEmail: target,
          mailVerified: false,
          emailVerified: false,
          emailChangedAt: admin.firestore.FieldValue.serverTimestamp(),
          profileUpdatedAt: new Date().toISOString(),
          authUid: identity.uid
        };

        tx.set(newProfileRef, updated);
        tx.set(changeEventRef, {
          uid: identity.uid,
          type: 'EMAIL',
          oldValue: previousEmail,
          newValue: target,
          changedAt: admin.firestore.FieldValue.serverTimestamp()
        });

        if (newProfileRef.path !== ctx.profileRef.path) {
          tx.delete(ctx.profileRef);
        }
      });

      return res.json({
        ok: true,
        message: 'Gmail changed successfully. Please log in again using the new Gmail and your existing password.',
        newEmail: target,
        reauthenticationRequired: true
      });
    }

    const existing = await db.collection('users').where('phone', '==', target).limit(1).get();

    if (!existing.empty && existing.docs[0].ref.path !== ctx.profileRef.path) {
      return res.status(409).json({ ok: false, message: 'This phone number is already used by another account.' });
    }

    const changeEventRef = db.collection('accountChangeEvents').doc();

    await db.runTransaction(async tx => {
      const profileSnap = await tx.get(ctx.profileRef);

      if (!profileSnap.exists) {
        throw new Error('Account profile was not found.');
      }

      const previousPhone = normalizePhone(profileSnap.data()?.phone || '');

      tx.set(ctx.profileRef, {
        phone: target,
        phoneVerified: true,
        phoneVerifiedAt: admin.firestore.FieldValue.serverTimestamp(),
        profileUpdatedAt: new Date().toISOString()
      }, { merge: true });

      tx.set(changeEventRef, {
        uid: identity.uid,
        type: 'PHONE',
        oldValue: previousPhone,
        newValue: target,
        changedAt: admin.firestore.FieldValue.serverTimestamp()
      });
    });

    return res.json({
      ok: true,
      message: 'Phone number connected after OTP verification to your current Gmail.'
    });

  } catch (error) {
    if (authEmailChanged && previousEmail && identityUid) {
      try {
        await auth.updateUser(identityUid, { email: previousEmail, emailVerified: false });
      } catch (rollbackError) {
        console.error('Email update rollback failed:', rollbackError);
      }
    }

    console.error('Account OTP verify error:', error);
    return res.status(500).json({
      ok: false,
      message: 'Unable to verify and save this change right now.'
    });
  }
});

// ==========================================
// JOIN MATCH / WITHDRAW OTP
// ==========================================

async function requireGoogleIdentity(req, res) {
  const identity = await readBearerIdentity(req, res);
  if (!identity) return null;

  const email = normalizeEmail(identity.decoded.email);

  if (!identity.decoded.email_verified || !validGmail(email)) {
    res.status(403).json({ ok: false, message: 'A verified Gmail account is required.' });
    return null;
  }

  const googleProvider = (identity.authUser.providerData || []).find(p => p.providerId === 'google.com');

  if (!googleProvider) {
    res.status(403).json({ ok: false, message: 'Link a Google account to this 2FC account first.' });
    return null;
  }

  return { uid: identity.uid, email };
}

function validAction(value) {
  return value === 'JOIN_MATCH' || value === 'WITHDRAW';
}

app.post('/api/action-otp/request', async (req, res) => {
  try {
    const identity = await requireGoogleIdentity(req, res);
    if (!identity) return;

    const action = String(req.body?.action || '');

    if (!validAction(action)) {
      return res.status(400).json({ ok: false, message: 'Invalid verification action.' });
    }

    const ref = db.collection('actionVerificationOtps').doc(`${identity.uid}_${action}`);
    const oldSnap = await ref.get();
    const old = oldSnap.exists ? oldSnap.data() : {};

    if (old.lastSentAt && now() - Number(old.lastSentAt) < RESEND_COOLDOWN_MS) {
      const wait = Math.ceil((RESEND_COOLDOWN_MS - (now() - Number(old.lastSentAt))) / 1000);
      return res.status(429).json({ ok: false, message: `Please wait ${wait} seconds before requesting another OTP.` });
    }

    const otp = randomOtp();
    await sendActionOtpEmail(identity.email, otp, action);

    await ref.set({
      uid: identity.uid,
      email: identity.email,
      action,
      otpHash: hash(otp),
      otpExpiresAt: now() + OTP_TTL_MS,
      lastSentAt: now(),
      attempts: 0
    });

    return res.json({
      ok: true,
      message: 'Verification OTP sent to your registered Gmail.'
    });

  } catch (error) {
    console.error('Action OTP request error:', error);
    return res.status(500).json({
      ok: false,
      message: 'Unable to send verification OTP right now.'
    });
  }
});

app.post('/api/action-otp/verify', async (req, res) => {
  try {
    const identity = await requireGoogleIdentity(req, res);
    if (!identity) return;

    const action = String(req.body?.action || '');
    const otp = String(req.body?.otp || '').trim();

    if (!validAction(action) || !/^\d{6}$/.test(otp)) {
      return res.status(400).json({ ok: false, message: 'Enter the 6-digit OTP.' });
    }

    const ref = db.collection('actionVerificationOtps').doc(`${identity.uid}_${action}`);

    const result = await db.runTransaction(async tx => {
      const snap = await tx.get(ref);

      if (!snap.exists) {
        return { status: 400, message: 'OTP expired. Please request a new OTP.' };
      }

      const record = snap.data() || {};

      if (record.uid !== identity.uid || record.email !== identity.email || record.action !== action) {
        return { status: 403, message: 'Verification session does not match this account.' };
      }

      if (Number(record.otpExpiresAt) <= now()) {
        tx.delete(ref);
        return { status: 400, message: 'OTP expired. Please request a new OTP.' };
      }

      if (Number(record.attempts || 0) >= MAX_OTP_ATTEMPTS) {
        tx.delete(ref);
        return { status: 429, message: 'Too many wrong attempts. Please request a new OTP.' };
      }

      if (hash(otp) !== record.otpHash) {
        const attempts = Number(record.attempts || 0) + 1;

        if (attempts >= MAX_OTP_ATTEMPTS) {
          tx.delete(ref);
          return { status: 429, message: 'Too many wrong attempts. Please request a new OTP.' };
        }

        tx.update(ref, { attempts });
        return { status: 400, message: `Wrong OTP. ${MAX_OTP_ATTEMPTS - attempts} attempts remaining.` };
      }

      tx.delete(ref);
      return { status: 200 };
    });

    if (result.status !== 200) {
      return res.status(result.status).json({ ok: false, message: result.message });
    }

    return res.json({
      ok: true,
      message: 'Gmail OTP verified successfully.'
    });

  } catch (error) {
    console.error('Action OTP verify error:', error);
    return res.status(500).json({
      ok: false,
      message: 'Unable to verify OTP right now.'
    });
  }
});

// ==========================================
// ACCOUNT ACTIVATION (REGISTRATION) OTP
// A new account is "pending" until the code sent to its Gmail is entered.
// Accounts without an accountStatus field (all older accounts) count as active.
// ==========================================

function registrationOtpRef(email) {
  return db.collection('registrationOtps').doc(hash(normalizeEmail(email)));
}

async function sendRegistrationOtpEmail(email, otp) {
  await sendEmail({
    to: email,
    subject: otpSubject(otp),
    text: `Your verification code is ${otp}\n\nYour 2FC E-SPORTS account activation OTP is ${otp}.\n\nThis OTP is valid for 60 seconds. After 5 wrong attempts, the OTP becomes invalid.\n\nIf you did not create this account, ignore this email.`,
    html: otpHtml('Activate Your Account', otp)
  });
}

async function readAccountForActivation(req, res) {
  const identity = await readBearerIdentity(req, res);
  if (!identity) return null;

  const profileSnap = await findProfileByUid(identity.uid, identity.authUser);

  if (!profileSnap) {
    res.status(404).json({ ok: false, message: '2FC account profile was not found for this login.' });
    return null;
  }

  const data = profileSnap.data() || {};
  const email = normalizeEmail(identity.authUser?.email || data.email || profileSnap.id);

  if (!validGmail(email)) {
    res.status(400).json({ ok: false, message: 'The registered Gmail is missing or invalid.' });
    return null;
  }

  return { identity, profileSnap, data, email };
}

app.post('/api/register-otp/request', async (req, res) => {
  try {
    const account = await readAccountForActivation(req, res);
    if (!account) return;

    if (account.data.accountStatus !== 'pending') {
      return res.status(400).json({ ok: false, message: 'This account is already activated.' });
    }

    const ref = registrationOtpRef(account.email);
    const previous = await ref.get();
    const previousData = previous.exists ? previous.data() : {};

    if (previousData.lastSentAt && now() - Number(previousData.lastSentAt) < RESEND_COOLDOWN_MS) {
      const wait = Math.ceil((RESEND_COOLDOWN_MS - (now() - Number(previousData.lastSentAt))) / 1000);
      return res.status(429).json({ ok: false, message: `Please wait ${wait} seconds before requesting another OTP.` });
    }

    const otp = randomOtp();

    await ref.set({
      uid: account.identity.uid,
      email: account.email,
      otpHash: hash(otp),
      otpExpiresAt: now() + OTP_TTL_MS,
      lastSentAt: now(),
      attempts: 0,
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    });

    try {
      await sendRegistrationOtpEmail(account.email, otp);
    } catch (mailError) {
      await ref.delete().catch(() => {});
      console.error('Activation OTP email delivery error:', mailError);
      return res.status(502).json({
        ok: false,
        message: 'OTP email could not be sent. Please try again.'
      });
    }

    return res.json({ ok: true, message: 'Activation OTP sent to your Gmail.' });
  } catch (error) {
    console.error('Activation OTP request error:', error);
    return res.status(500).json({ ok: false, message: 'Unable to send OTP right now.' });
  }
});

app.post('/api/register-otp/verify', async (req, res) => {
  try {
    const account = await readAccountForActivation(req, res);
    if (!account) return;

    const otp = String(req.body?.otp || '').trim();

    if (!/^\d{6}$/.test(otp)) {
      return res.status(400).json({ ok: false, message: 'Enter the 6-digit OTP.' });
    }

    if (account.data.accountStatus !== 'pending') {
      return res.status(400).json({ ok: false, message: 'This account is already activated.' });
    }

    const ref = registrationOtpRef(account.email);

    const result = await db.runTransaction(async tx => {
      const snap = await tx.get(ref);

      if (!snap.exists) {
        return { status: 400, message: 'OTP expired. Please request a new OTP.' };
      }

      const record = snap.data() || {};

      if (
        record.email !== account.email ||
        record.uid !== account.identity.uid ||
        Number(record.otpExpiresAt || 0) <= now() ||
        !record.otpHash
      ) {
        tx.delete(ref);
        return { status: 400, message: 'OTP expired. Please request a new OTP.' };
      }

      if (Number(record.attempts || 0) >= MAX_OTP_ATTEMPTS) {
        tx.delete(ref);
        return { status: 429, message: 'Too many wrong attempts. Please request a new OTP.' };
      }

      if (hash(otp) !== record.otpHash) {
        const attempts = Number(record.attempts || 0) + 1;

        if (attempts >= MAX_OTP_ATTEMPTS) {
          tx.delete(ref);
          return { status: 429, message: 'Too many wrong attempts. Please request a new OTP.' };
        }

        tx.update(ref, { attempts });
        return { status: 400, message: `Wrong OTP. ${MAX_OTP_ATTEMPTS - attempts} attempts remaining.` };
      }

      tx.delete(ref);
      tx.update(account.profileSnap.ref, {
        accountStatus: 'active',
        activatedAt: admin.firestore.FieldValue.serverTimestamp()
      });

      return { status: 200 };
    });

    if (result.status !== 200) {
      return res.status(result.status).json({ ok: false, message: result.message });
    }

    await auth.updateUser(account.identity.uid, { emailVerified: true }).catch(error => {
      console.error('Could not mark Auth email as verified:', error.message);
    });

    return res.json({ ok: true, message: 'Account activated successfully.' });
  } catch (error) {
    console.error('Activation OTP verify error:', error);
    return res.status(500).json({ ok: false, message: 'Unable to verify OTP right now.' });
  }
});

// ==========================================
// PASSWORD RESET OTP
// ==========================================

function passwordResetRef(email) {
  return db.collection('passwordResetOtps').doc(hash(normalizeEmail(email)));
}

// Password reset is allowed only for an ACTIVATED account that has a real profile.
// Returns null when allowed, or { status, message } when not allowed.
async function checkResetAllowed(user) {
  const profileSnap = await findProfileByUid(user.uid, user);

  if (!profileSnap) {
    return { status: 404, message: 'No registered 2FC account was found for this Gmail.' };
  }

  if ((profileSnap.data() || {}).accountStatus === 'pending') {
    return {
      status: 403,
      message: 'This account is not activated yet. Please activate it with the code sent to your Gmail first.'
    };
  }

  return null;
}

app.post('/api/password-otp/request', async (req, res) => {
  try {
    const email = normalizeEmail(req.body?.email);

    if (!validGmail(email)) {
      return res.status(400).json({ ok: false, message: 'Enter a valid registered Gmail.' });
    }

    let user;

    try {
      user = await auth.getUserByEmail(email);
    } catch (error) {
      if (error.code === 'auth/user-not-found') {
        return res.status(404).json({
          ok: false,
          message: 'No registered 2FC account was found for this Gmail.'
        });
      }
      throw error;
    }

    const notAllowed = await checkResetAllowed(user);
    if (notAllowed) {
      return res.status(notAllowed.status).json({ ok: false, message: notAllowed.message });
    }

    const ref = passwordResetRef(email);
    const previous = await ref.get();
    const previousData = previous.exists ? previous.data() : {};

    if (previousData.lastSentAt && now() - Number(previousData.lastSentAt) < RESEND_COOLDOWN_MS) {
      const wait = Math.ceil((RESEND_COOLDOWN_MS - (now() - Number(previousData.lastSentAt))) / 1000);
      return res.status(429).json({ ok: false, message: `Please wait ${wait} seconds before requesting another OTP.` });
    }

    const otp = randomOtp();

    const record = {
      uid: user.uid,
      email,
      otpHash: hash(otp),
      otpExpiresAt: now() + OTP_TTL_MS,
      lastSentAt: now(),
      attempts: 0,
      resetTokenHash: null,
      resetExpiresAt: 0,
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    };

    await ref.set(record);

    try {
      await sendOtpEmail(email, otp);
    } catch (mailError) {
      await ref.delete().catch(() => {});
      console.error('Password OTP email delivery error:', mailError);

      return res.status(502).json({
        ok: false,
        message: 'OTP email could not be sent. Check the mail server configuration and try again.'
      });
    }

    return res.json({
      ok: true,
      message: 'OTP sent to your registered Gmail.'
    });

  } catch (error) {
    console.error('OTP request error:', error);
    return res.status(500).json({
      ok: false,
      message: 'Unable to send OTP right now.'
    });
  }
});

app.post('/api/password-otp/verify', async (req, res) => {
  try {
    const email = normalizeEmail(req.body?.email);
    const otp = String(req.body?.otp || '').trim();

    if (!validGmail(email) || !/^\d{6}$/.test(otp)) {
      return res.status(400).json({ ok: false, message: 'Enter the 6-digit OTP.' });
    }

    const ref = passwordResetRef(email);
    const resetToken = randomToken();

    const result = await db.runTransaction(async tx => {
      const snap = await tx.get(ref);

      if (!snap.exists) {
        return { status: 400, message: 'OTP expired. Please request a new OTP.' };
      }

      const record = snap.data() || {};

      if (record.email !== email || Number(record.otpExpiresAt || 0) <= now() || !record.otpHash) {
        tx.delete(ref);
        return { status: 400, message: 'OTP expired. Please request a new OTP.' };
      }

      if (Number(record.attempts || 0) >= MAX_OTP_ATTEMPTS) {
        tx.delete(ref);
        return { status: 429, message: 'Too many wrong attempts. Please request a new OTP.' };
      }

      if (hash(otp) !== record.otpHash) {
        const attempts = Number(record.attempts || 0) + 1;

        if (attempts >= MAX_OTP_ATTEMPTS) {
          tx.delete(ref);
          return { status: 429, message: 'Too many wrong attempts. Please request a new OTP.' };
        }

        tx.update(ref, { attempts });
        return { status: 400, message: `Wrong OTP. ${MAX_OTP_ATTEMPTS - attempts} attempts remaining.` };
      }

      tx.update(ref, {
        otpHash: null,
        otpExpiresAt: 0,
        attempts: 0,
        resetTokenHash: hash(resetToken),
        resetExpiresAt: now() + RESET_SESSION_TTL_MS
      });

      return { status: 200 };
    });

    if (result.status !== 200) {
      return res.status(result.status).json({ ok: false, message: result.message });
    }

    return res.json({ ok: true, resetToken });

  } catch (error) {
    console.error('OTP verify error:', error);
    return res.status(500).json({
      ok: false,
      message: 'Unable to verify OTP right now.'
    });
  }
});

app.post('/api/password-otp/reset', async (req, res) => {
  try {
    const email = normalizeEmail(req.body?.email);
    const resetToken = String(req.body?.resetToken || '');
    const newPassword = String(req.body?.newPassword || '');
    const confirmPassword = String(req.body?.confirmPassword || '');

    if (!validGmail(email) || !resetToken) {
      return res.status(400).json({ ok: false, message: 'Invalid reset session.' });
    }

    if (newPassword.length < 6) {
      return res.status(400).json({ ok: false, message: 'Password must be at least 6 characters.' });
    }

    if (newPassword !== confirmPassword) {
      return res.status(400).json({ ok: false, message: 'Passwords do not match.' });
    }

    const ref = passwordResetRef(email);
    const snap = await ref.get();
    const record = snap.exists ? snap.data() : null;

    if (
      !record?.resetTokenHash ||
      Number(record.resetExpiresAt || 0) <= now() ||
      hash(resetToken) !== record.resetTokenHash
    ) {
      return res.status(400).json({
        ok: false,
        message: 'Reset session expired. Please start again.'
      });
    }

    const user = await auth.getUserByEmail(email);

    const notAllowed = await checkResetAllowed(user);
    if (notAllowed) {
      return res.status(notAllowed.status).json({ ok: false, message: notAllowed.message });
    }

    await auth.updateUser(user.uid, { password: newPassword });

    await db.collection('passwordChangeEvents').add({
      uid: user.uid,
      email,
      changedAt: admin.firestore.FieldValue.serverTimestamp(),
      method: '6-digit-email-otp'
    });

    await ref.delete();

    return res.json({
      ok: true,
      message: 'Password changed successfully. You can now login.'
    });

  } catch (error) {
    console.error('Password reset error:', error);
    return res.status(500).json({
      ok: false,
      message: 'Unable to change password right now.'
    });
  }
});

// ==========================================
// DEPOSIT PAYMENT REQUESTS
// ==========================================

// The payment page reads users/{email}.transactions for its history.
// A new request is stored as PENDING only; wallet balance is never changed.

const DEPOSIT_METHODS = {
  bkash: '01335982376',
  nagad: '01621018516',
  rocket: '018989159682',
  binance: '892202741'
};

// ADMIN: save the USD to BDT rate.
app.post('/api/admin/payments/dollar-rate', async (req, res) => {
  try {
    const actor = await requireAdminActor(req, res);
    if (!actor) return;

    const rate = Number(req.body?.rate);
    if (!Number.isFinite(rate) || rate <= 0) {
      return res.status(400).json({ ok: false, message: 'Enter a valid rate greater than 0.' });
    }

    await db.collection('siteSettings').doc('withdrawalDollarRate').set({
      rate,
      usdToBdt: rate,
      baseCurrency: 'USD',
      targetCurrency: 'BDT',
      updatedAt: new Date().toISOString()
    }, { merge: true });

    return res.json({ ok: true, rate });
  } catch (error) {
    console.error('Dollar rate save error:', error);
    return res.status(500).json({ ok: false, message: 'Unable to save the dollar rate.' });
  }
});

app.get('/api/payments/dollar-rate', async (req, res) => {
  try {
    const identity = await readBearerIdentity(req, res);
    if (!identity) return;

    const rateSnap = await db.collection('siteSettings')
      .doc('withdrawalDollarRate')
      .get();

    const rate = rateSnap.exists
      ? Number((rateSnap.data() || {}).rate) || 0
      : 0;

    return res.json({ ok: true, rate });
  } catch (error) {
    console.error('Dollar rate request error:', error);
    return res.status(500).json({
      ok: false,
      message: 'Unable to load the current dollar rate.'
    });
  }
});

app.post('/api/payments/deposits', async (req, res) => {
  console.log('🔥 DEPOSIT REQUEST RECEIVED');

  try {
    const identity = await readBearerIdentity(req, res);
    if (!identity) {
      console.log('❌ DEPOSIT AUTHENTICATION FAILED');
      return;
    }

    console.log('✅ DEPOSIT USER VERIFIED:', identity.uid);

    const amountBdt = Number(req.body?.amountBdt);
    const method = String(req.body?.method || '').trim().toLowerCase();
    const trxId = String(req.body?.trxId || '').trim();
    const paymentNumber = String(req.body?.paymentNumber || '').trim();

    if (!Number.isSafeInteger(amountBdt) || amountBdt <= 0) {
      return res.status(400).json({
        ok: false,
        message: 'সঠিক Deposit Amount পাওয়া যায়নি।'
      });
    }

    if (!Object.prototype.hasOwnProperty.call(DEPOSIT_METHODS, method)) {
      return res.status(400).json({
        ok: false,
        message: 'Invalid payment method.'
      });
    }

    if (paymentNumber !== DEPOSIT_METHODS[method]) {
      return res.status(400).json({
        ok: false,
        message: 'Payment number does not match the selected method.'
      });
    }

    if (trxId.length < 6 || trxId.length > 160 || /\s/.test(trxId)) {
      return res.status(400).json({
        ok: false,
        message: 'সঠিক Transaction ID দিন (স্পেস ছাড়া, কমপক্ষে ৬ অক্ষর)।'
      });
    }

    const profileSnap = await findProfileByUid(identity.uid, identity.authUser);
    if (!profileSnap) {
      return res.status(404).json({
        ok: false,
        message: '2FC account profile was not found. Please contact support.'
      });
    }

    const profileRef = profileSnap.ref;
    const profileData = profileSnap.data() || {};
    const accountEmail = normalizeEmail(identity.authUser.email || profileData.email || profileRef.id);

    if (!validGmail(accountEmail)) {
      return res.status(400).json({
        ok: false,
        message: 'A valid registered Gmail account is required.'
      });
    }

    const orderNumber = '2FC-DP-' + Date.now().toString(36).toUpperCase()
      + '-' + crypto.randomBytes(3).toString('hex').toUpperCase();

    const deposit = {
      type: 'DEPOSIT',
      category: 'DEPOSIT',
      method,
      amountBdt,
      amount: amountBdt,
      trxId,
      orderNumber,
      paymentNumber,
      status: 'PENDING',
      createdAt: new Date().toISOString(),
      uid: identity.uid,
      email: accountEmail
    };

    await db.runTransaction(async tx => {
      const latestSnap = await tx.get(profileRef);
      if (!latestSnap.exists) {
        throw new Error('2FC account profile was not found.');
      }

      const latest = latestSnap.data() || {};
      const existing = Array.isArray(latest.transactions) ? latest.transactions : [];

      const duplicate = existing.some(item =>
        String(item?.trxId || '').trim().toLowerCase() === trxId.toLowerCase()
        && String(item?.method || '').trim().toLowerCase() === method
      );

      if (duplicate) {
        const error = new Error('এই Transaction ID দিয়ে Payment Request আগেই জমা হয়েছে।');
        error.code = 'DUPLICATE_DEPOSIT';
        throw error;
      }

      tx.update(profileRef, {
        transactions: admin.firestore.FieldValue.arrayUnion(deposit)
      });

      // The Admin Panel and the user's Deposit History both read this collection.
      tx.set(db.collection('deposits').doc(orderNumber), {
        userEmail: accountEmail,
        userName: String(profileData.name || ''),
        uid: identity.uid,
        method,
        amount: amountBdt,
        amountBdt,
        trxId,
        orderNumber,
        paymentNumber,
        status: 'PENDING',
        createdAt: deposit.createdAt
      });
    });

    console.log('Deposit request submitted:', {
      uid: identity.uid,
      method,
      orderNumber
    });

    return res.status(201).json({
      ok: true,
      message: 'Payment request submitted successfully.',
      deposit: {
        orderNumber,
        status: 'PENDING',
        amountBdt,
        method
      }
    });

  } catch (error) {
    if (error.code === 'DUPLICATE_DEPOSIT') {
      return res.status(409).json({ ok: false, message: error.message });
    }

    console.error('Deposit payment request error:', error);
    return res.status(500).json({
      ok: false,
      message: 'Payment request could not be saved. Please try again.'
    });
  }
});

// ==========================================
// ADMIN: DEPOSIT CONFIRMATION (approve / reject / sync)
// ==========================================

// Verifies the Admin Panel login and returns { uid, role }, or answers the request and returns null.
async function requireAdminActor(req, res) {
  const header = String(req.headers.authorization || '');
  const match = header.match(/^Bearer\s+(.+)$/i);

  if (!match) {
    res.status(401).json({ ok: false, message: 'Please login again.' });
    return null;
  }

  if (!adminAuth) {
    res.status(500).json({ ok: false, message: 'Admin verification is not configured on the server.' });
    return null;
  }

  let decoded;
  try {
    decoded = await adminAuth.verifyIdToken(match[1], true);
  } catch {
    res.status(401).json({ ok: false, message: 'Login session expired. Please login again.' });
    return null;
  }

  if (ADMIN_OWNER_UID && decoded.uid === ADMIN_OWNER_UID) {
    return { uid: decoded.uid, role: 'owner' };
  }

  const adminUser = await adminAuth.getUser(decoded.uid);

  if (!adminUser.email || !adminUser.emailVerified) {
    res.status(403).json({ ok: false, message: 'Please verify your Gmail before using Admin access.' });
    return null;
  }

  const adminSnap = await db.collection('admins').doc(decoded.uid).get();
  const adminData = adminSnap.exists ? (adminSnap.data() || {}) : null;

  if (!adminData || adminData.role !== 'admin' || adminData.active !== true || adminData.status !== 'approved') {
    res.status(403).json({ ok: false, message: 'Admin access নেই অথবা account inactive.' });
    return null;
  }

  return { uid: decoded.uid, role: 'admin' };
}

function isSameDepositTxn(txn, deposit, id) {
  if (!txn || String(txn.type || '').toUpperCase() !== 'DEPOSIT') return false;

  const order = String(deposit.orderNumber || id);

  if (txn.orderNumber) return String(txn.orderNumber) === order;

  return String(txn.trxId || '').toLowerCase() === String(deposit.trxId || '').toLowerCase()
    && String(txn.method || '').toLowerCase() === String(deposit.method || '').toLowerCase();
}

async function decideDeposit(req, res, approve) {
  try {
    const actor = await requireAdminActor(req, res);
    if (!actor) return;

    const id = String(req.params.id || '').trim();
    const reason = String(req.body?.reason || '').trim().slice(0, 300);

    if (!id) {
      return res.status(400).json({ ok: false, message: 'Invalid deposit request.' });
    }

    const depositRef = db.collection('deposits').doc(id);

    const result = await db.runTransaction(async tx => {
      const depositSnap = await tx.get(depositRef);

      if (!depositSnap.exists) {
        return { status: 404, message: 'Deposit request পাওয়া যায়নি।' };
      }

      const deposit = depositSnap.data() || {};

      if (String(deposit.status || 'PENDING').toUpperCase() !== 'PENDING') {
        return { status: 409, message: 'এই Request আগেই process করা হয়েছে।' };
      }

      const email = normalizeEmail(deposit.userEmail || deposit.email);
      const userRef = db.collection('users').doc(email);
      const userSnap = await tx.get(userRef);

      if (!email || !userSnap.exists) {
        return { status: 404, message: 'User পাওয়া যায়নি।' };
      }

      const amount = Number(deposit.amountBdt ?? deposit.amount ?? 0);

      if (approve && !(amount > 0)) {
        return { status: 400, message: 'Deposit amount সঠিক নয়।' };
      }

      const user = userSnap.data() || {};
      const nowIso = new Date().toISOString();
      const list = Array.isArray(user.transactions) ? user.transactions : [];

      const transactions = list.map(txn => {
        if (!isSameDepositTxn(txn, deposit, id)) return txn;

        return approve
          ? { ...txn, status: 'COMPLETED', approvedAt: nowIso, ...(reason ? { approvalReason: reason } : {}) }
          : { ...txn, status: 'REJECTED', rejectedAt: nowIso, ...(reason ? { rejectionReason: reason } : {}) };
      });

      if (approve) {
        tx.update(userRef, {
          balance: admin.firestore.FieldValue.increment(amount),
          transactions
        });

        tx.update(depositRef, {
          status: 'APPROVED',
          approvedAt: nowIso,
          approvedBy: actor.uid,
          ...(reason ? { approvalReason: reason } : {})
        });
      } else {
        tx.update(userRef, { transactions });

        tx.update(depositRef, {
          status: 'REJECTED',
          rejectedAt: nowIso,
          rejectedBy: actor.uid,
          ...(reason ? { rejectionReason: reason } : {})
        });
      }

      return { status: 200, amount };
    });

    if (result.status !== 200) {
      return res.status(result.status).json({ ok: false, message: result.message });
    }

    return res.json({ ok: true, creditedAmountBdt: approve ? result.amount : 0 });
  } catch (error) {
    console.error('Deposit decision error:', error);
    return res.status(500).json({ ok: false, message: 'Deposit update করা যায়নি। আবার চেষ্টা করুন।' });
  }
}

app.post('/api/admin/deposits/:id/approve', (req, res) => decideDeposit(req, res, true));
app.post('/api/admin/deposits/:id/reject', (req, res) => decideDeposit(req, res, false));

// Copies older pending deposit requests (saved only inside a user's profile)
// into the "deposits" collection so they appear in the Admin Panel.
app.post('/api/admin/deposits/sync', async (req, res) => {
  try {
    const actor = await requireAdminActor(req, res);
    if (!actor) return;

    const usersSnap = await db.collection('users').get();
    const items = [];

    usersSnap.forEach(userDoc => {
      const user = userDoc.data() || {};
      const list = Array.isArray(user.transactions) ? user.transactions : [];

      list.forEach(txn => {
        if (
          txn &&
          String(txn.type || '').toUpperCase() === 'DEPOSIT' &&
          String(txn.status || '').toUpperCase() === 'PENDING' &&
          txn.orderNumber
        ) {
          items.push({ email: normalizeEmail(user.email || userDoc.id), name: String(user.name || ''), txn });
        }
      });
    });

    let created = 0;

    for (let i = 0; i < items.length; i += 200) {
      const chunk = items.slice(i, i + 200);
      const refs = chunk.map(item => db.collection('deposits').doc(String(item.txn.orderNumber)));
      const existing = await db.getAll(...refs);
      const batch = db.batch();
      let writes = 0;

      existing.forEach((snap, index) => {
        if (snap.exists) return;

        const { email, name, txn } = chunk[index];
        const amountBdt = Number(txn.amountBdt ?? txn.amount ?? 0);

        batch.set(refs[index], {
          userEmail: email,
          userName: name,
          uid: String(txn.uid || ''),
          method: String(txn.method || ''),
          amount: amountBdt,
          amountBdt,
          trxId: String(txn.trxId || ''),
          orderNumber: String(txn.orderNumber),
          paymentNumber: String(txn.paymentNumber || ''),
          status: 'PENDING',
          createdAt: String(txn.createdAt || new Date().toISOString())
        });

        writes += 1;
      });

      if (writes) {
        await batch.commit();
        created += writes;
      }
    }

    return res.json({ ok: true, created });
  } catch (error) {
    console.error('Deposit sync error:', error);
    return res.status(500).json({ ok: false, message: 'Deposit sync করা যায়নি।' });
  }
});

// ==========================================
// ERROR HANDLER
// ==========================================

// ==========================================
// ADMIN: PUSH NOTIFICATION (FCM)
// ==========================================
app.post('/api/push/send', async (req, res) => {
  try {
    const actor = await requireAdminActor(req, res);
    if (!actor) return;

    const title = String(req.body?.title || '').trim().slice(0, 100);
    const body = String(req.body?.message || '').trim().slice(0, 1000);
    const url = String(req.body?.targetUrl || '').trim().slice(0, 500);
    const recipients = Array.isArray(req.body?.recipients) ? req.body.recipients.slice(0, 500) : [];

    if (!title || !body || !recipients.length) {
      return res.status(400).json({ ok: false, message: 'Title, message and users are required.' });
    }

    const refs = recipients
      .map((r) => ({ email: String(r?.email || '').trim().toLowerCase(), notificationId: String(r?.notificationId || '') }))
      .filter((r) => r.email && !r.email.includes('/'));

    const snaps = refs.length ? await db.getAll(...refs.map((r) => db.collection('users').doc(r.email))) : [];
    const targets = [];
    snaps.forEach((snap, i) => {
      const token = snap.exists ? String(snap.data().fcmToken || '') : '';
      if (token) targets.push({ token, ref: snap.ref, notificationId: refs[i].notificationId });
    });

    let sent = 0;
    let failed = 0;

    if (targets.length) {
      const result = await admin.messaging().sendEach(targets.map((t) => ({
        token: t.token,
        data: { title, body, url: url || '/', notificationId: t.notificationId },
        webpush: { headers: { Urgency: 'high', TTL: '86400' } }
      })));

      sent = result.successCount;
      failed = result.failureCount;

      // Remove tokens of uninstalled or reset devices.
      await Promise.allSettled(result.responses.map((r, i) =>
        r.error?.code === 'messaging/registration-token-not-registered'
          ? targets[i].ref.update({ fcmToken: admin.firestore.FieldValue.delete() })
          : null
      ));
    }

    return res.json({ ok: true, sent, failed, noDevice: recipients.length - targets.length });
  } catch (error) {
    console.error('Push send error:', error);
    return res.status(500).json({ ok: false, message: 'Push sending failed.' });
  }
});

app.use((err, req, res, next) => {
  console.error('Unhandled server error:', err);
  res.status(500).json({
    ok: false,
    message: 'Internal server error.'
  });
});

app.listen(PORT, () => {
  console.log(`2FC E-SPORTS OTP backend running on port ${PORT}`);
});

import express, {type Request, type RequestHandler} from 'express';
import {createServer, type IncomingMessage, type ServerResponse} from 'node:http';
import {Defender, type ProtectedContext} from '@kiwidefender/node';
const e = new Defender('type-test');
declare function verified(req: Request | IncomingMessage): ProtectedContext;
const middleware: RequestHandler = e.middleware<Request>(req => verified(req));
const app = express();
app.get('/test', middleware, (_req,res) => { res.send('ok'); });
const core = e.middleware<IncomingMessage>(req => verified(req));
createServer((req: IncomingMessage, res: ServerResponse) => {
  core(req,res,() => { res.end('ok'); }).catch(() => res.destroy());
});

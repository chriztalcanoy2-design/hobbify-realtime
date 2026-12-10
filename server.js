import { createHmac, timingSafeEqual } from 'node:crypto'
import { createServer } from 'node:http'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import dotenv from 'dotenv'
import express from 'express'
import { Server } from 'socket.io'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
dotenv.config({ path: resolve(root, '.env') })

const secret = process.env.REALTIME_SECRET || ''
if (Buffer.byteLength(secret) < 32) {
  throw new Error('Set REALTIME_SECRET to a random value of at least 32 characters in the project .env file.')
}

const allowedOrigins = (process.env.REALTIME_CORS_ORIGINS || 'http://localhost:5173')
  .split(',')
  .map((origin) => origin.trim())
  .filter(Boolean)

function verifyToken(token) {
  const [payload, signature, extra] = String(token || '').split('.')
  if (!payload || !signature || extra) return null

  const expected = createHmac('sha256', secret).update(payload).digest()
  let received
  try {
    received = Buffer.from(signature, 'hex')
  } catch {
    return null
  }
  if (received.length !== expected.length || !timingSafeEqual(received, expected)) return null

  try {
    const claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'))
    const validMember = Number.isSafeInteger(claims.member_id) && claims.member_id > 0
    const validAdmin = claims.role === 'admin' && claims.member_id === null
    if ((!validMember && !validAdmin) || !Number.isSafeInteger(claims.exp) || claims.exp <= Date.now() / 1000) return null
    return claims
  } catch {
    return null
  }
}

function safeEqual(left, right) {
  const a = Buffer.from(String(left || ''))
  const b = Buffer.from(String(right || ''))
  return a.length === b.length && timingSafeEqual(a, b)
}

const app = express()
app.disable('x-powered-by')
app.use(express.json({ limit: '16kb' }))

app.get('/health', (_req, res) => res.json({ ok: true }))

const server = createServer(app)
const io = new Server(server, {
  cors: {
    origin: (origin, callback) => {
      if (!origin || allowedOrigins.includes(origin)) callback(null, true)
      else callback(new Error('Origin is not allowed to connect to realtime.'))
    },
    methods: ['GET', 'POST'],
  },
})

io.use((socket, next) => {
  const claims = verifyToken(socket.handshake.auth?.token)
  if (!claims) return next(new Error('Authentication required.'))
  socket.data.memberId = claims.member_id
  socket.data.role = claims.role || 'member'
  next()
})

io.on('connection', (socket) => {
  if (socket.data.memberId) socket.join(`member:${socket.data.memberId}`)
})

app.post('/internal/publish', (req, res) => {
  if (!safeEqual(req.get('x-realtime-secret'), secret)) {
    return res.status(401).json({ error: 'Unauthorized.' })
  }

  const recipient = Number(req.body?.recipient_member_id)
  const event = req.body?.event
  const payload = req.body?.payload
  const domains = ['categories', 'friends', 'hobby_logs', 'hobbies', 'member_hobbies', 'members', 'messages', 'notifications', 'posts', 'spots']
  if (event === 'data:changed') {
    if (recipient !== 0 || !payload || !domains.includes(payload.domain)) {
      return res.status(422).json({ error: 'Invalid realtime event.' })
    }
    io.emit('data:changed', { domain: payload.domain })
    return res.status(202).json({ ok: true, delivered: io.engine.clientsCount })
  }
  if (!Number.isSafeInteger(recipient) || recipient < 1 || !['post:notification', 'message:new'].includes(event) || !payload || typeof payload !== 'object') {
    return res.status(422).json({ error: 'Invalid realtime event.' })
  }

  const room = io.of('/').adapter.rooms.get(`member:${recipient}`)
  const delivered = room?.size || 0
  io.to(`member:${recipient}`).emit(event, payload)
  res.status(202).json({ ok: true, delivered })
})

const port = Number(process.env.PORT || process.env.REALTIME_PORT || 8003)
const host = process.env.REALTIME_HOST || '127.0.0.1'
server.listen(port, host, () => {
  console.log(`Hobbify realtime server listening on ${host}:${port}`)
})

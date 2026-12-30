import assert from 'node:assert/strict';
import test from 'node:test';
import { boundedBody, boundedDocument, maxSize } from '../dist/providers/remote-document.js';

test('bounded documents decode reused chunks including split UTF-8 characters', async () => {
  async function* bytes() {
    const chunk = new Uint8Array(1);
    for (const byte of Buffer.from('Zürich, 東京')) {
      chunk[0] = byte;
      yield chunk;
    }
  }
  assert.equal(await boundedBody(bytes()), 'Zürich, 東京');
  const exact = new Response('x'.repeat(maxSize));
  assert.equal((await boundedDocument(exact)).length, maxSize);
  assert.equal(exact.body.locked, false);
  await assert.rejects(boundedDocument(new Response(Uint8Array.of(0xe2))), TypeError);
});

test('bounded documents stop oversized or invalid responses without waiting for cleanup', async () => {
  for (const chunk of [new Uint8Array(maxSize + 1), Uint8Array.of(0xff)]) {
    let canceled = false;
    const body = new ReadableStream({
      start(controller) {
        controller.enqueue(chunk);
      },
      cancel() {
        canceled = true;
        return new Promise(() => {});
      },
    });
    await assert.rejects(boundedDocument(new Response(body)));
    assert.equal(canceled, true);
    assert.equal(body.locked, false);
  }
});

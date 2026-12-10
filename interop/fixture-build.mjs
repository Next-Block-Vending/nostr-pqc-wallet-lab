import { fileURLToPath } from 'node:url';

const release = 'bin/Release/net10.0/';
export const relayAssembly = fileURLToPath(new URL('./' + release + 'RelayInterop.dll', import.meta.url));
export const publishedAssembly = fileURLToPath(new URL('./nostr-client/' + release + 'PublishedClient.dll', import.meta.url));
export const nativeAssembly = fileURLToPath(new URL('./nostr-client/native/' + release + 'NativeOnly.dll', import.meta.url));

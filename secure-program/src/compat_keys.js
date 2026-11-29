// The master key items the programs before the rebuild made.

/** The keys of an item whose name is not "k." and a key_id: a value of 32 bytes is a master key,
 *  and its key_id is computed from it. The keys are computed from a master key as before the
 *  rebuild, so the credential records encrypted under that key open as they are. */
function compatDeviceKey(name, masterKey) {
  return deriveKeys(masterKey);
}

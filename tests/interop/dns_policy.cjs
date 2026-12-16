// Evaluate only the CLI's preview, without installing a system rule.
const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const vm = require('node:vm');
const path = require('node:path');

const binary = path.resolve(__dirname, '../../target/debug/fabric-rs');
const preview = execFileSync(binary, ['dns', 'setup', '--print', '--user', 'gate-user'], {encoding: 'utf8'});
let check;
vm.runInNewContext(preview, {
    polkit: {addRule(rule) { check = rule; }, Result: {YES: 'allow'}}
});
const service = {user: 'gate-user', system_unit: 'fabric-rs.service'};
for (const id of ['org.freedesktop.resolve1.set-domains', 'org.freedesktop.resolve1.set-dns-servers']) {
    assert.equal(check({id}, service), 'allow');
    assert.equal(check({id}, {...service, user: 'unrelated'}), undefined);
    assert.equal(check({id}, {...service, system_unit: 'fabric.service'}), undefined);
    assert.equal(check({id}, {user: 'gate-user'}), undefined);
}
assert.equal(check({id: 'org.freedesktop.resolve1.flush-caches'}, service), undefined);
console.log('DNS rule preview matched only the expected service, account and resolver actions');

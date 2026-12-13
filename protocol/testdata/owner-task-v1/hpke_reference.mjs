// Independent RFC 9180 base-mode vector for Owner implementations. ALL keys
// here are public test fixtures. Production senders use a fresh ephemeral key.
import {createCipheriv,createHash,createHmac,createPrivateKey,createPublicKey,diffieHellman} from 'node:crypto';
import {readFileSync} from 'node:fs';
const buf=s=>Buffer.from(s), cat=(...v)=>Buffer.concat(v), sha=b=>createHash('sha256').update(b).digest();
function u16(n){const b=Buffer.alloc(2);b.writeUInt16BE(n);return b;}
function u32(n){const b=Buffer.alloc(4);b.writeUInt32BE(n);return b;}
const field=v=>cat(u16(buf(v).length),buf(v));
function cbor(x){
 const head=(major,n)=>n<24?buf([major*32+n]):n<256?buf([major*32+24,n]):cat(buf([major*32+25]),u16(n));
 if(typeof x==='number')return head(0,x);
 if(Array.isArray(x))return cat(head(4,x.length),...x.map(cbor));
 const b=buf(x);return cat(head(typeof x==='string'?3:2,b.length),b);
}
const empty=Buffer.alloc(0),kem=cat(buf('KEM'),u16(32)),suite=cat(buf('HPKE'),u16(32),u16(1),u16(3));
const mac=(key,data)=>createHmac('sha256',key).update(data).digest();
const extract=(s,salt,label,ikm)=>mac(salt,cat(buf('HPKE-v1'),s,buf(label),ikm));
// All output sizes in this suite fit in a single HKDF-Expand block.
const expand=(s,prk,label,info,length)=>mac(prk,cat(u16(length),buf('HPKE-v1'),s,buf(label),info,buf([1]))).subarray(0,length);
const sk=seed=>createPrivateKey({format:'der',type:'pkcs8',key:cat(Buffer.from('302e020100300506032b656e04220420','hex'),seed)});
const pub=k=>createPublicKey(k).export({format:'der',type:'spki'}).subarray(-32);
const base=JSON.parse(readFileSync(new URL('vectors.json',import.meta.url)))[0];
const nodes=[], declarations=[];
for(const [role,instance,offset] of [['local','local-a',0],['policy','policy-b',64]]){
 const seed=Buffer.from(Array.from({length:32},(_,i)=>offset+1+i)),key=sk(seed),pk=pub(key);
 const ephem=sk(Buffer.from(Array.from({length:32},(_,i)=>offset+33+i))),enc=pub(ephem);
 const rk=Buffer.alloc(32,offset+11),password=buf('fixture-'+role);
 const pin=sha(cat(buf('agent-wallet/owner-recipient/x25519/v1\0'),pk));
 const ref=sha(cat(buf('agent-wallet/mpc-recovery-id/v1\0'),rk)).toString('hex');
 const info=cat(buf('agent-wallet/owner-input-hpke/v1\0'),...['submit','test',instance,role,'W1','K1','CREATE1','raw32',ref].map(field),Buffer.from(base.hash_hex,'hex'),u32(1),pin);
 const dh=diffieHellman({privateKey:ephem,publicKey:createPublicKey(key)});
 const shared=expand(kem,extract(kem,empty,'eae_prk',dh),'shared_secret',cat(enc,pk),32);
 const context=cat(buf([0]),extract(suite,empty,'psk_id_hash',empty),extract(suite,empty,'info_hash',info));
 const secret=extract(suite,shared,'secret',empty);
 const aead=createCipheriv('chacha20-poly1305',expand(suite,secret,'key',context,32),expand(suite,secret,'base_nonce',context,12),{authTagLength:16});
 const plain=cat(field(password),field(rk));const ct=cat(aead.update(plain),aead.final(),aead.getAuthTag());
 const box=cat(u32(1),pin,enc,ct);
 nodes.push({role,recipient_seed:seed.toString('hex'),info:info.toString('hex'),plaintext:plain.toString('hex'),sealed_input:box.toString('base64')});
 declarations.push([1,pin,'raw32',ref,sha(box)]);
}
const old=Buffer.from(base.body_hex,'hex'),prefix=cat(buf([0xa9,1]),cbor('agent-wallet/owner-wallet-task/v1'));
if(!old.subarray(0,prefix.length).equals(prefix))throw Error('unexpected original task');
const domain='agent-wallet/owner-wallet-task/sealed/v1';
const body=cat(buf([0xaa,1]),cbor(domain),old.subarray(prefix.length),cbor(11),cbor(declarations));
const vector=JSON.stringify({body_hex:body.toString('hex'),hash_hex:sha(cat(buf(domain+'\0'),body)).toString('hex'),nodes},null,2)+'\n';
if(process.argv.includes('--print'))process.stdout.write(vector);
else if(readFileSync(new URL('hpke-vector.json',import.meta.url),'utf8')!==vector)throw Error('sealed grant vector mismatch');

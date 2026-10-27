#!/usr/bin/env python3
"""Execute matching calldata/storage in geth evm, compare four token guests.

The commission's fixed bytecode is used unchanged for evm-erc20-transfer.
For checked Rust token logic, independently assembled EVM implements checked
balance/overflow/allowance rules. Eight mixed-block transfers execute in order,
feeding geth's returned storage to the next transaction. Python serializes and
compares state; it does not execute EVM opcodes or decide transfer success.
"""
import json
from capture import ART, ARM, REPO, run, save, sha
from qemu_abi import execute

EVM=ARM/'tools/geth-alltools-linux-amd64-1.17.10-1df30b18/evm'
ADDR='0x0000000000000000000000000000000000000010'
FIXED='60403560003554818110601d5781900360003555602035540160203555005b60006000fd'

def checked_code(allowance=False):
    code=bytearray(); fixes=[]
    def push(v):
        nonlocal code
        n=max(1,(v.bit_length()+7)//8); code+=bytes([0x5f+n])+v.to_bytes(n,'big')
    def op(v): code.append(v)
    def load(off): push(off); op(0x51)
    def store(off): push(off); op(0x52)
    def reject():
        op(0x61); fixes.append(len(code)); code.extend(b'\0\0'); op(0x57)
    # Preserve calldata slots, values and sum in memory. EVM's arithmetic and
    # comparison stack order is exercised by both success and revert controls.
    for off in [0,32,64]: push(off); op(0x35); store(off)
    load(0); op(0x54); store(96)
    load(32); op(0x54); store(128)
    load(64); load(96); op(0x10); reject() # sender < amount
    load(64); load(128); op(0x01); store(160)
    load(128); load(160); op(0x10); reject() # sum < old recipient
    if allowance:
        push(2); op(0x54); store(192)
        load(64); load(192); op(0x10); reject()
    load(64); load(96); op(0x03); load(0); op(0x55)
    load(160); load(32); op(0x55)
    if allowance: load(64); load(192); op(0x03); push(2); op(0x55)
    op(0x00)
    label=len(code); op(0x5b); push(0); push(0); op(0xfd)
    for i in fixes: code[i:i+2]=label.to_bytes(2,'big')
    return code.hex()

def geth_call(name,code,storage,fromslot,toslot,amount):
    folder=ART/'evm'; folder.mkdir(exist_ok=True)
    genesis={'config':{'chainId':1,'homesteadBlock':0,'eip150Block':0,'eip155Block':0,
       'eip158Block':0,'byzantiumBlock':0,'constantinopleBlock':0,'petersburgBlock':0,
       'istanbulBlock':0,'berlinBlock':0,'londonBlock':0},'nonce':'0x0','timestamp':'0x0',
       'extraData':'0x','gasLimit':'0x989680','difficulty':'0x1','alloc':{ADDR:{'balance':'0x0',
       'storage':{'0x'+format(k,'064x'):'0x'+format(v,'064x') for k,v in storage.items()}}}}
    path=folder/(name+'-prestate.json'); save(path,genesis)
    calldata=b''.join(v.to_bytes(32,'big') for v in [fromslot,toslot,amount])
    rec,out,err=run('geth-'+name,[EVM,'run','--dump','--prestate',path,'--receiver',ADDR,'--input',calldata.hex(),code])
    assert rec['exit']==0, err
    state,off=json.JSONDecoder().raw_decode(out.decode())
    trailer=out.decode()[off:]
    assert 'error:' not in trailer or 'error: execution reverted' in trailer, trailer
    success='error:' not in trailer
    actual={k:0 for k in storage}
    for k,v in state['accounts'][ADDR].get('storage',{}).items(): actual[int(k,16)]=int(v,16)
    row={'name':name,'evm_version':'1.17.10-stable-1df30b18','bytecode':code,'calldata':calldata.hex(),
         'pre_storage':{str(k):str(v) for k,v in storage.items()},'post_storage':{str(k):str(v) for k,v in actual.items()},
         'success':success,'geth_dump':state,'geth_trailer':trailer,'command':rec,'prestate':sha(path)}
    save(folder/(name+'-receipt.json'),row)
    return success,actual,row

def main():
    folder=ART/'evm'; folder.mkdir(exist_ok=True)
    codes={'checked-transfer':checked_code(),'checked-allowance':checked_code(True),'fixed-transfer':FIXED}
    save(folder/'bytecodes.json',codes)
    # Calibrate geth+serialization with success, insufficient funds, overflow,
    # allowance failure, and the fixed contract's intentional modulo arithmetic.
    controls=[('success',codes['checked-transfer'],{0:10,1:20},3,True,{0:7,1:23}),
      ('insufficient',codes['checked-transfer'],{0:2,1:20},3,False,{0:2,1:20}),
      ('overflow',codes['checked-transfer'],{0:10,1:2**256-1},1,False,{0:10,1:2**256-1}),
      ('allowance-fail',codes['checked-allowance'],{0:10,1:20,2:2},3,False,{0:10,1:20,2:2}),
      ('allowance-success',codes['checked-allowance'],{0:10,1:20,2:5},3,True,{0:7,1:23,2:2}),
      ('modular-fixed',FIXED,{0:10,1:2**256-1},1,True,{0:9,1:0})]
    for name,code,storage,amount,es,ep in controls:
        status,post,_=geth_call('control-'+name,code,storage,0,1,amount)
        assert status==es and post==ep, (name,status,post,es,ep)
    seeds=[('fresh',(ART/'native/seed.bin').read_bytes()),('zero',bytes(32)),('ff',bytes([255])*32),
           ('small-ascending',b''.join(i.to_bytes(8,'little') for i in [100,3,2,5])),
           ('fresh-second',(ART/'qemu/fresh-second.bin').read_bytes())]
    rows=[]
    for label,seed in seeds:
        rotate=lambda n:int.from_bytes(seed[n:]+seed[:n],'little')
        sender,receiver,amount,allowance=[rotate(n) for n in [0,8,16,24]]
        for guest in ['erc20-transfer','erc20-transfer-from','erc20-mixed-block','evm-erc20-transfer']:
            calls=[]
            if guest=='erc20-mixed-block':
                storage=dict(enumerate([sender,receiver,amount,allowance])); mask=0
                for i in range(8):
                    status,storage,receipt=geth_call(f'{guest}-{label}-tx{i}',codes['checked-transfer'],storage,i%4,(i+1)%4,seed[i])
                    mask|=int(status)<<i; calls.append(receipt)
                reference=mask.to_bytes(8,'little')+b''.join(storage[i].to_bytes(32,'little') for i in range(4))
            else:
                storage={0:sender,1:receiver}
                if guest=='erc20-transfer-from': storage[2]=allowance
                code=FIXED if guest=='evm-erc20-transfer' else codes['checked-allowance' if guest=='erc20-transfer-from' else 'checked-transfer']
                status,storage,receipt=geth_call(f'{guest}-{label}',code,storage,0,1,amount); calls.append(receipt)
                reference=int(status).to_bytes(8,'little')+b''.join(storage[i].to_bytes(32,'little') for i in range(len(storage)))
            actual,q=execute(REPO/f'guests/{guest}.elf',seed,folder/f'{guest}-{label}-qemu.json')
            row={'guest':guest,'seed_label':label,'seed_hex':seed.hex(),'reference_output':reference.hex(),
                 'guest_output':actual.hex(),'equal':actual==reference,'transactions':calls}
            rows.append(row); save(folder/'comparisons.json',rows)
            print(guest,label,'MATCH' if row['equal'] else 'DIFFER',flush=True)
    good=sum(r['equal'] for r in rows)
    print(f'GETH_REFERENCE {good}/{len(rows)} MATCH; CONTROLS {len(controls)}/{len(controls)}')
    return 0 if good==len(rows) else 1

if __name__=='__main__': raise SystemExit(main())

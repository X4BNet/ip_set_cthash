#!/usr/bin/env python3
"""Compile the actual packet lookup callbacks with deterministic conntrack fixtures."""
from pathlib import Path
import hashlib
import json
import os
import resource
import subprocess
import sys
import tempfile

SOURCE = Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).resolve().parents[1]/'src/ip_set_cthash_ipport.c'
raw=SOURCE.read_text()
def function(name):
    start=raw.index('static int\n'+name+'(')
    opening=raw.index('{',start);depth=1;end=opening+1
    while depth:
        depth += (raw[end]=='{')-(raw[end]=='}');end+=1
    return raw[start:end]
callbacks='\n'.join(function('hash_ipport'+str(family)+'_kadt') for family in (4,6))
PRELUDE=r'''
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <linux/netfilter/ipset/ip_set.h>
union address { uint32_t ip; uint32_t all[4]; };
union protocol { struct { uint16_t port; } tcp; };
struct tuple_side { union address u3; union protocol u; uint8_t protonum; };
struct nf_conntrack_tuple { struct tuple_side src,dst; };
struct nf_conn { struct { struct nf_conntrack_tuple tuple; } tuplehash[2]; int is_template; };
struct sk_buff { struct nf_conn *ct; int reply; };
struct xt_action_param { int unused; };
struct ip_set_ext { int unused; };
struct ip_set_adt_opt { unsigned flags,cmdflags; struct ip_set_ext ext; };
struct hash_ipport4_elem { uint32_t ip; uint16_t port; uint8_t proto; };
struct hash_ipport6_elem { union address ip; uint16_t port; uint8_t proto; };
struct ip_set;
typedef int (*ipset_adtfn)(struct ip_set *,const void *,const struct ip_set_ext *,const struct ip_set_ext *,unsigned);
struct variant { ipset_adtfn adt[3]; };
struct ip_set { struct variant *variant; };
enum ip_conntrack_info { FIXTURE_ORIGINAL,FIXTURE_REPLY };
#define IP_CT_DIR_ORIGINAL 0
#define IP_SET_INIT_KEXT(skb,opt,set) {0}
static struct nf_conn *nf_ct_get(const struct sk_buff *skb,enum ip_conntrack_info *info)
{ *info=skb->reply?FIXTURE_REPLY:FIXTURE_ORIGINAL;return skb->ct; }
static int nf_ct_is_template(const struct nf_conn *ct){return ct->is_template;}
static unsigned family,called,checks,mismatches;
static union address captured_ip;
static uint16_t captured_port;
static uint8_t captured_proto;
static int capture(struct ip_set *set,const void *element,const struct ip_set_ext *ext,const struct ip_set_ext *mext,unsigned flags)
{
 if(family==4){const struct hash_ipport4_elem *e=element;captured_ip.ip=e->ip;captured_port=e->port;captured_proto=e->proto;}
 else{const struct hash_ipport6_elem *e=element;captured_ip=e->ip;captured_port=e->port;captured_proto=e->proto;}
 called++;return 42;
}
'''
DRIVER=r'''
int main(void)
{
 struct variant variant={.adt={capture,capture,capture}};
 struct ip_set set={.variant=&variant};
 struct nf_conn conn={0};
 struct sk_buff skb={.ct=&conn};
 struct ip_set_adt_opt opt={0};
 struct nf_conntrack_tuple *original=&conn.tuplehash[0].tuple;
 unsigned side,reply,protocol,missing,adt;int result;
 original->src.u3=(union address){.all={0x11223344,0x55667788,0x99aabbcc,0xddeeff00}};
 original->dst.u3=(union address){.all={0x10203040,0x50607080,0x90a0b0c0,0xd0e0f000}};
 original->src.u.tcp.port=0x3412;original->dst.u.tcp.port=0x7856;
 for(family=4;family<=6;family+=2){
  for(reply=0;reply<2;reply++)for(protocol=6;protocol<=17;protocol+=11)for(side=0;side<4;side++){
   union address wanted_ip=(side&1)?original->src.u3:original->dst.u3;
   uint16_t wanted_port=(side&2)?original->src.u.tcp.port:original->dst.u.tcp.port;
   opt.flags=((side&1)?IPSET_DIM_ONE_SRC:0)|((side&2)?IPSET_DIM_TWO_SRC:0);
   original->dst.protonum=protocol;skb.reply=reply;called=0;
   result=family==4?hash_ipport4_kadt(&set,&skb,0,IPSET_TEST,&opt):hash_ipport6_kadt(&set,&skb,0,IPSET_TEST,&opt);
   checks++;
   if(result!=42||called!=1||memcmp(&captured_ip,&wanted_ip,family==4?4:16)||captured_port!=wanted_port||captured_proto!=protocol){
    mismatches++;printf("dimension mismatch: IPv%u reply=%u protocol=%u ip=%s port=%s actual_port=%u expected_port=%u\n",family,reply,protocol,(side&1)?"src":"dst",(side&2)?"src":"dst",captured_port,wanted_port);
   }
  }
  for(missing=0;missing<2;missing++)for(adt=0;adt<3;adt++){
   skb.ct=missing?&conn:0;conn.is_template=missing;called=0;
   result=family==4?hash_ipport4_kadt(&set,&skb,0,adt,&opt):hash_ipport6_kadt(&set,&skb,0,adt,&opt);
   checks++;if(called||result!=(adt==IPSET_TEST?0:-EINVAL))mismatches++;
  }
  skb.ct=&conn;conn.is_template=0;
 }
 printf("{\"checks\":%u,\"mismatches\":%u}\n",checks,mismatches);
 return mismatches?1:0;
}
'''
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
with tempfile.TemporaryDirectory(prefix='cthash-dimensions-',dir=os.environ.get('TMPDIR','/tmp')) as directory:
    directory=Path(directory);source=directory/'fixture.c';binary=directory/'fixture'
    source.write_text(PRELUDE+callbacks+DRIVER)
    subprocess.run([os.environ.get('CC','cc'),'-std=gnu11','-O2','-Wall','-Wextra','-Werror','-Wno-unused-parameter',str(source),'-o',str(binary)],check=True)
    run=subprocess.run([str(binary)],text=True,capture_output=True,cwd=directory)
    print(run.stdout,end='')
    print(json.dumps(dict(status='PASS' if run.returncode==0 else 'FAIL',source_sha256=hashlib.sha256(SOURCE.read_bytes()).hexdigest(),scope='Actual production callbacks with deterministic tuple/flag stubs; real packet and kernel regression remains required.')))
    raise SystemExit(run.returncode)

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <pthread.h>
static const uint64_t RC[24]={0x0000000000000001ULL,0x0000000000008082ULL,0x800000000000808aULL,0x8000000080008000ULL,0x000000000000808bULL,0x0000000080000001ULL,0x8000000080008081ULL,0x8000000000008009ULL,0x000000000000008aULL,0x0000000000000088ULL,0x0000000080008009ULL,0x000000008000000aULL,0x000000008000808bULL,0x800000000000008bULL,0x8000000000008089ULL,0x8000000000008003ULL,0x8000000000008002ULL,0x8000000000000080ULL,0x000000000000800aULL,0x800000008000000aULL,0x8000000080008081ULL,0x8000000000008080ULL,0x0000000080000001ULL,0x8000000080008008ULL};
static const int ROT[5][5]={{0,36,3,41,18},{1,44,10,45,2},{62,6,43,15,61},{28,55,25,21,56},{27,20,39,8,14}};
static inline uint64_t rol(uint64_t x,int s){return s?(x<<s)|(x>>(64-s)):x;}
static void keccak_f(uint64_t a[25]){
 for(int r=0;r<24;r++){
  uint64_t c[5], d[5];
  for(int x=0;x<5;x++) c[x]=a[x]^a[x+5]^a[x+10]^a[x+15]^a[x+20];
  for(int x=0;x<5;x++) d[x]=c[(x+4)%5]^rol(c[(x+1)%5],1);
  for(int x=0;x<5;x++) for(int y=0;y<5;y++) a[x+5*y]^=d[x];
  uint64_t b[25];
  for(int x=0;x<5;x++) for(int y=0;y<5;y++) b[y+5*((2*x+3*y)%5)]=rol(a[x+5*y],ROT[x][y]);
  for(int x=0;x<5;x++) for(int y=0;y<5;y++) a[x+5*y]=b[x+5*y]^((~b[((x+1)%5)+5*y])&b[((x+2)%5)+5*y]);
  a[0]^=RC[r];
 }
}
static uint8_t SALT[32]; static uint8_t SENDER[20];
static volatile int found=0;
static void hash_nonce(uint64_t nonce, uint8_t out[32]){
 uint8_t in[136]={0}; memcpy(in,SALT,32); memcpy(in+32,SENDER,20);
 for(int i=0;i<8;i++) in[52+24+i]=(nonce>>(8*(7-i)))&0xff;
 in[84]=0x01; in[135]|=0x80;
 uint64_t st[25]={0}; memcpy(st,in,136); keccak_f(st); memcpy(out,st,32);
}
static void* worker(void* arg){
 long id=(long)arg; uint64_t nonce=(uint64_t)id; uint8_t out[32];
 while(!found){
  hash_nonce(nonce,out);
  if(out[0]==0&&out[1]==0&&out[2]==0&&out[3]==0&&out[4]==0&&(out[5]&0xc0)==0){
   found=1; printf("FOUND nonce=%lu hash=",nonce); for(int i=0;i<32;i++) printf("%02x",out[i]); printf("\n"); fflush(stdout);
   FILE*f=fopen("/home/hatch/workspace/chipart_nonce.txt","w"); fprintf(f,"%lu\n",nonce); fclose(f); return NULL;
  }
  nonce+=4;
 }
 return NULL;
}
int main(int argc,char**argv){
 if(argc>1 && strcmp(argv[1],"test")==0){
  uint8_t msg[136]={0}; const char*str="chip404.trial.v1"; memcpy(msg,str,16); msg[16]=0x01; msg[135]|=0x80; uint64_t st[25]={0}; memcpy(st,msg,136); keccak_f(st); memcpy(SALT,st,32);
  const char* hex="fd7703C52dde7C3bCfb74cF334f78100cc37e16B"; for(int i=0;i<20;i++){unsigned v; sscanf(hex+2*i,"%2x",&v); SENDER[i]=v;}
  for(int n=0;n<3;n++){uint8_t out[32]; hash_nonce(n,out); printf("%d ",n); for(int i=0;i<32;i++) printf("%02x",out[i]); printf("\n");}
  return 0;
 }
 uint8_t msg[136]={0}; const char*str="chip404.trial.v1"; memcpy(msg,str,16); msg[16]=0x01; msg[135]|=0x80; uint64_t st[25]={0}; memcpy(st,msg,136); keccak_f(st); memcpy(SALT,st,32);
 const char* hex="fd7703C52dde7C3bCfb74cF334f78100cc37e16B"; for(int i=0;i<20;i++){unsigned v; sscanf(hex+2*i,"%2x",&v); SENDER[i]=v;}
 pthread_t th[4]; for(long i=0;i<4;i++) pthread_create(&th[i],NULL,worker,(void*)i);
 for(int i=0;i<4;i++) pthread_join(th[i],NULL);
 return 0;
}

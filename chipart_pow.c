#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <pthread.h>
static const uint64_t RC[24]={0x0000000000000001ULL,0x0000000000008082ULL,0x800000000000808aULL,0x8000000080008000ULL,0x000000000000808bULL,0x0000000080000001ULL,0x8000000080008081ULL,0x8000000000008009ULL,0x000000000000008aULL,0x0000000000000088ULL,0x0000000080008009ULL,0x000000008000000aULL,0x000000008000808bULL,0x800000000000008bULL,0x8000000000008089ULL,0x8000000000008003ULL,0x8000000000008002ULL,0x8000000000000080ULL,0x000000000000800aULL,0x800000008000000aULL,0x8000000080008081ULL,0x8000000000008080ULL,0x0000000080000001ULL,0x8000000080008008ULL};
static const int ROT[25]={0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14};
static const int PI[25]={10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1,0};
static inline uint64_t rol(uint64_t x,int s){return s?(x<<s)|(x>>(64-s)):x;}
static void keccak_f(uint64_t st[25]){
 for(int r=0;r<24;r++){
  uint64_t bc[5]; for(int i=0;i<5;i++) bc[i]=st[i]^st[i+5]^st[i+10]^st[i+15]^st[i+20];
  for(int i=0;i<5;i++){uint64_t t=bc[(i+4)%5]^rol(bc[(i+1)%5],1); for(int j=0;j<25;j+=5) st[j+i]^=t;}
  uint64_t t=st[1]; for(int i=0;i<24;i++){int j=PI[i]; bc[0]=st[j]; st[j]=rol(t,ROT[i]); t=bc[0];}
  for(int j=0;j<25;j+=5){uint64_t row[5]; for(int i=0;i<5;i++) row[i]=st[j+i]; for(int i=0;i<5;i++) st[j+i]^=(~row[(i+1)%5])&row[(i+2)%5];}
  st[0]^=RC[r];
 }
}
static uint8_t SALT[32]; static uint8_t SENDER[20];
static volatile int found=0;
static void* worker(void* arg){
 long id=(long)arg; uint64_t nonce=(uint64_t)id; uint8_t in[136]; uint64_t st[25];
 memcpy(in,SALT,32); memcpy(in+32,SENDER,20);
 while(!found){
  uint8_t nb[32]={0}; for(int i=0;i<8;i++) nb[31-i]=(nonce>>(8*i))&0xff;
  memcpy(in+52,nb,32);
  memset(st,0,sizeof(st));
  for(int i=0;i<136;i++) ((uint8_t*)st)[i]=in[i];
  ((uint8_t*)st)[84]=0x01; ((uint8_t*)st)[135]|=0x80;
  keccak_f(st);
  uint8_t out[32]; memcpy(out,st,32);
  if(out[0]==0&&out[1]==0&&out[2]==0&&out[3]==0&&out[4]==0&&(out[5]&0xc0)==0){
   found=1; printf("FOUND nonce=%lu hash=",nonce); for(int i=0;i<32;i++) printf("%02x",out[i]); printf("\n"); fflush(stdout);
   FILE*f=fopen("/home/hatch/workspace/chipart_nonce.txt","w"); fprintf(f,"%lu\n",nonce); fclose(f); return NULL;
  }
  nonce+=4;
 }
 return NULL;
}
int main(void){
 uint8_t msg[136]={0}; const char*s="chip404.trial.v1"; memcpy(msg,s,16); msg[16]=0x01; msg[135]|=0x80; uint64_t st[25]={0}; for(int i=0;i<136;i++) ((uint8_t*)st)[i]=msg[i]; keccak_f(st); memcpy(SALT,st,32);
 const char* hex="fd7703C52dde7C3bCfb74cF334f78100cc37e16B"; for(int i=0;i<20;i++){unsigned v; sscanf(hex+2*i,"%2x",&v); SENDER[i]=v;}
 pthread_t th[4]; for(long i=0;i<4;i++) pthread_create(&th[i],NULL,worker,(void*)i);
 for(int i=0;i<4;i++) pthread_join(th[i],NULL);
 return 0;
}

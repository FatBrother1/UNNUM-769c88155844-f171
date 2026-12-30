#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
static uint64_t pm(uintptr_t va){int fd=open("/proc/self/pagemap",O_RDONLY);uint64_t e=0;if(fd>=0){pread(fd,&e,8,(off_t)(va/4096*8));close(fd);}return e;}
int main(){setvbuf(stdout,NULL,_IONBF,0);
 uint8_t *p=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 volatile uint8_t x=*p; (void)x;
 uint64_t e=pm((uintptr_t)p);
 printf("read-fault va=%p pm=%#llx pfn=%#llx\n",p,(unsigned long long)e,(unsigned long long)(e&((1ULL<<55)-1)));
 *p=0x5a;
 e=pm((uintptr_t)p);
 printf("write-fault pm=%#llx pfn=%#llx\n",(unsigned long long)e,(unsigned long long)(e&((1ULL<<55)-1)));
 size_t len=(size_t)64*(2u<<20);
 uint8_t *raw=mmap(NULL,len,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE,-1,0);
 uintptr_t base=((uintptr_t)raw+(2u<<20)-1)&~(uintptr_t)((2u<<20)-1);
 volatile uint8_t y=*(volatile uint8_t*)base;(void)y;
 e=pm(base);
 printf("2M-aligned read-fault pm=%#llx pfn=%#llx\n",(unsigned long long)e,(unsigned long long)(e&((1ULL<<55)-1)));
 return 0;}

# Process Inspector

A Linux CLI tool to inspect, dump, and search the memory of running processes via `/proc`.

## Build
make

## Usage
sudo ./proc_inspector [options]

  -p <pid>      select process by PID
  -l            list all running processes
  -m            show memory map
  -d            dump all regions
  -D <limit>    dump with byte limit per region
  -s <string>   search for string in memory
  -f <name>     filter regions by name (heap, stack, ...)
  -r <perms>    filter regions by perms (rw, rwx, ...)

## Examples
sudo ./proc_inspector -l
sudo ./proc_inspector -p 1234 -m
sudo ./proc_inspector -p 1234 -s password -f heap
sudo ./proc_inspector -p 1234 -d -D 4096
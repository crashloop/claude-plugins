# id: deep.cpu_sample
# about: A live CPU, memory and I/O sample: vmstat over three 5 second intervals.
# scope: host
# cost: heavy
# timeout: 30
# limit: 256
# needs: vmstat

vmstat 5 3

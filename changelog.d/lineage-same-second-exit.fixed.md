- Process lineage (ws4): when a process and a reuse of its process id start and exit within the same second, the
  second exit record is no longer lost as a repeat, so no later child is linked to the ended process.

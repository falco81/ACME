/* acme agent - its window on DSM's desktop (DSM 7): a DSM window holding the package's page
   (index.cgi, the same page as before) - DSM's frame, title bar and buttons are DSM's own. */
Ext.namespace("SYNO.SDS.AcmeAgent");

Ext.define("SYNO.SDS.AcmeAgent.Application", {
    extend: "SYNO.SDS.AppInstance",
    appWindowName: "SYNO.SDS.AcmeAgent.MainWindow",
    constructor: function () {
        this.callParent(arguments);
    }
});

Ext.define("SYNO.SDS.AcmeAgent.MainWindow", {
    extend: "SYNO.SDS.AppWindow",
    constructor: function (a) {
        this.appInstance = a.appInstance;
        SYNO.SDS.AcmeAgent.MainWindow.superclass.constructor.call(this, Ext.apply({
            layout: "fit",
            resizable: true,
            cls: "syno-app-win",
            maximizable: true,
            minimizable: true,
            width: 1060,
            height: 760,
            html: '<iframe src="webman/3rdparty/acmeagent/index.cgi?t=' + new Date().getTime() +
                  '" title="acme agent" style="width:100%;height:100%;border:0;margin:0;display:block"></iframe>'
        }, a));
    },
    onClose: function () {
        SYNO.SDS.AcmeAgent.MainWindow.superclass.onClose.apply(this, arguments);
        this.doClose();
        return true;
    }
});

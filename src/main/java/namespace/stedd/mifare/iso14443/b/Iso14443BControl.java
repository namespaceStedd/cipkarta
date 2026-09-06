package namespace.stedd.mifare.iso14443.b;

import namespace.stedd.data.type.ExoByte;
import namespace.stedd.data.type.ExoCollection;
import namespace.stedd.data.type.number.Math;
import namespace.stedd.mifare.CmdSystem;
import namespace.stedd.mifare.MifareCmd;
import namespace.stedd.mifare.MifareReader;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static namespace.stedd.mifare.iso14443.b.Iso14443BCommand.*;

/**
 * Управление картами типа B стандарта ISO 14443.
 * @author Namespace Stedd
 */
public class Iso14443BControl extends CmdSystem {

    /**
     * Создание центра управления картами типа B стандарта ISO 14443.
     * @author Namespace Stedd
     * @param reader считыватель Mifare
     */
    public Iso14443BControl(MifareReader reader) {
        super(reader);
    }

    /**
     * Установка параметров протокола в данном сеансе связи с картой типа В.
     * @author Namespace Stedd
     * @param params входные параметры (см. ISO 14443-3 п. 7.10.1,
     *               кроме первого байта 0x1D и двух заключительных байтов CRC_B)
     * @return ответ (см. ISO 14443-3 п. 7.11, кроме двух заключительных байтов CRC_B)
     */
    public byte[] attribB(byte[] params) {
        return this.getDynamicDataOnly(AttribB, ExoByte.mergeByteArrays(
                new byte[] { (byte) params.length },
                params
        ));
    }

    /**
     * Перевод активной карты типа B в состояние Halt.
     * @author Namespace Stedd
     * @param pupi псевдоуникальный идентификатор карты
     * @return успех перевода
     */
    public boolean haltB(byte[] pupi) {
        return this.applied(HaltB, pupi.length == 4 ? pupi : new byte[4]);
    }

    /**
     * Активация карт типа B, находящихся в состоянии Idle.
     * @author Namespace Stedd
     * @param afi идентификатор семейства приложений
     *            (некий фильтр, если равен 0, то активируются все карты)
     * @param slotQuantity количество временных слотов
     * @return массив информаций об активированных картах
     */
    public CarbBInfo[] activateIdleB(byte afi, int slotQuantity) {
        return this.activate(ActivateIdleB, afi, slotQuantity);
    }

    /**
     * Активация карт типа B, находящихся в состоянии Halt.
     * @author Namespace Stedd
     * @param afi идентификатор семейства приложений
     *            (некий фильтр, если равен 0, то активируются все карты)
     * @param slotQuantity количество временных слотов
     * @return массив информаций об активированных картах
     */
    public CarbBInfo[] activateWakeupB(byte afi, int slotQuantity) {
        return this.activate(ActivateWakeupB, afi, slotQuantity);
    }

    /**
     * Активация карт типа B.
     * @author Namespace Stedd
     * @param afi идентификатор семейства приложений
     *            (некий фильтр, если равен 0, то активируются все карты)
     * @param slotQuantity количество временных слотов
     * @return массив информаций об активированных картах
     */
    private CarbBInfo[] activate(MifareCmd cmd, byte afi, int slotQuantity) {
        if (!cmd.equals(ActivateIdleB, ActivateWakeupB)) {
            return new CarbBInfo[0];
        }
        byte sni = slotQuantity > 0 && slotQuantity <= 16 ?
                Math.degreeOf(slotQuantity, 2).byteValue() :
                0;
        byte[] data = this.getData(cmd, afi, sni);
        List<CarbBInfo> list = new ArrayList<>();
        for (int i = 0; i < data.length; i += 11) {
            byte[] cardI = Arrays.copyOfRange(data, i, java.lang.Math.min(data.length, i + 11));
            CarbBInfo cardIInfo = CarbBInfo.fromByteArray(cardI);
            list.add(cardIInfo);
        }
        return ExoCollection.toArray(list, CarbBInfo.class);
    }

}

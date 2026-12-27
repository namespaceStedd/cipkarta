package namespace.stedd.mifare.tda8029;

import namespace.stedd.data.type.ExoCollection;
import namespace.stedd.data.type.ExoNumber;
import namespace.stedd.mifare.CmdSystem;
import namespace.stedd.mifare.MifareReader;
import namespace.stedd.mifare.type.SamAnswer;

import java.util.Arrays;

import static namespace.stedd.mifare.tda8029.Tda8029Command.*;

/**
 * Работа с TDA8029.
 * @author Namespace Stedd
 */
public class Tda8029Control extends CmdSystem {

    /**
     * Создание центра работы с TDA8029.
     * @author Namespace Stedd
     * @param reader считыватель Mifare.
     */
    public Tda8029Control(MifareReader reader) {
        super(reader);
    }

    /**
     * Непосредственный обмен с TDA.
     * Отправляет команду в формате ALPARI на микросхему TDA8029.
     * @author Namespace Stedd
     * @param cmdCode код команды, отправляемой на TDA8029 (см. документацию на TDA8029)
     * @param sendData команда (не включает заголовок и байт контрольной суммы LRC)
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer exchangeSam(byte cmdCode, byte[] sendData) {
        return this.getSamData(TDA8029Exchange, true, ExoCollection.mergeArrays(
                new byte[] { cmdCode },
                ExoNumber.toByteArray((short) sendData.length),
                sendData
        ));
    }

    /**
     * Непосредственный обмен с TDA.
     * Отправляет команду в формате ALPARI на микросхему TDA8029.
     * @author Namespace Stedd
     * @param cmdCode код команды, отправляемой на TDA8029 (см. документацию на TDA8029)
     * @param sendData команда (не включает заголовок и байт контрольной суммы LRC)
     * @return ответ от TDA8029 (не включает заголовок и байт контрольной суммы LRC).
     * Если ACK[1] = 0x80, то TDA8029 вернула ошибку.
     * Код этой ошибки будет сохранен в rec_data, а rec_len будет = 0x0001
     */
    public byte[] exchange(byte cmdCode, byte[] sendData) {
        byte[] data = this.exchangeSam(cmdCode, sendData).getData();
        return Arrays.copyOfRange(data, Math.min(2, data.length), data.length);
    }

    /**
     * Сброс TDA.
     * Выполняет перезапуск микросхемы.
     * @author Namespace Stedd
     * @param interval интервал выключенного состояния, мс. Если равен 0, то TDA не включается
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer resetSam(int interval) {
        return this.getSamData(TDA8029Reset, true, (byte) interval);
    }

    /**
     * Сброс TDA.
     * Выполняет перезапуск микросхемы.
     * @author Namespace Stedd
     * @param interval интервал выключенного состояния, мс. Если равен 0, то TDA не включается
     * @return успех сброса
     */
    public boolean reset(int interval) {
        return this.resetSam(interval).isOk();
    }

}
